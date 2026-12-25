//! Windows-only implementation of the launcher.
//!
//! Design constraints (ADR-0005 + M2 contract):
//!   - runs as the non-privileged `argus` user via Task Scheduler task
//!     `ArgusLauncher`;
//!   - never accepts a command line or arguments for the sample from the job;
//!   - sample path is confined to C:\Users\Public\Downloads\<safe-name>;
//!   - starts the sample suspended, writes `started.json` {"pid": N}, waits for
//!     `resume.flag` containing `resume`, then resumes;
//!   - assigns the sample to a Job Object with KILL_ON_JOB_CLOSE so children die
//!     with the run, waits child_grace_ms after the root exits, enforces the
//!     timeout and writes `result.json` {"exit_code": N|null, "timed_out": bool}
//!     plus optional `result-details.json`.

use std::ffi::c_void;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use argus_launcher::protocol::{
    self, DEFAULT_RUN_DIR, Job, RESUME_FLAG_CONTENT, RunOutcome, RunReport, SAMPLE_DIR,
};
use argus_launcher::sha256;

const CREATE_SUSPENDED: u32 = 0x0000_0004;
const WAIT_OBJECT_0: u32 = 0x0000_0000;
const WAIT_TIMEOUT: u32 = 0x0000_0102;
const WAIT_FAILED: u32 = 0xFFFF_FFFF;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
const JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION_CLASS: u32 = 1;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
const RESUME_POLL_MS: u64 = 25;

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: i32,
    dw_y: i32,
    dw_x_size: i32,
    dw_y_size: i32,
    dw_x_count_chars: i32,
    dw_y_count_chars: i32,
    dw_fill_attribute: u32,
    dw_flags: u32,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: *mut c_void,
    h_std_output: *mut c_void,
    h_std_error: *mut c_void,
}

#[repr(C)]
struct ProcessInformation {
    h_process: *mut c_void,
    h_thread: *mut c_void,
    dw_process_id: u32,
    dw_thread_id: u32,
}

#[repr(C)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
struct JobObjectExtendedLimitInformation {
    basic_limit_information: JobObjectBasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[repr(C)]
struct JobObjectBasicAccountingInformation {
    total_user_time: i64,
    total_kernel_time: i64,
    this_period_total_user_time: i64,
    this_period_total_kernel_time: i64,
    total_page_fault_count: u32,
    total_processes: u32,
    active_processes: u32,
    total_terminated_processes: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateProcessW(
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *mut c_void,
        lp_thread_attributes: *mut c_void,
        b_inherit_handles: i32,
        dw_creation_flags: u32,
        lp_environment: *mut c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *const StartupInfoW,
        lp_process_information: *mut ProcessInformation,
    ) -> i32;
    fn ResumeThread(h_thread: *mut c_void) -> u32;
    fn TerminateProcess(h_process: *mut c_void, u_exit_code: u32) -> i32;
    fn TerminateJobObject(h_job: *mut c_void, u_exit_code: u32) -> i32;
    fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
    fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn CreateJobObjectW(lp_job_attributes: *mut c_void, lp_name: *const u16) -> *mut c_void;
    fn SetInformationJobObject(
        h_job: *mut c_void,
        job_object_information_class: u32,
        lp_job_object_information: *const c_void,
        cb_job_object_information_length: u32,
    ) -> i32;
    fn AssignProcessToJobObject(h_job: *mut c_void, h_process: *mut c_void) -> i32;
    fn QueryInformationJobObject(
        h_job: *mut c_void,
        job_object_information_class: u32,
        lp_job_object_information: *mut c_void,
        cb_job_object_information_length: u32,
        lp_return_length: *mut u32,
    ) -> i32;
    fn GetFileAttributesW(lp_file_name: *const u16) -> u32;
    fn GetCurrentProcessId() -> u32;
}

struct Handle(*mut c_void);

impl Handle {
    fn raw(&self) -> *mut c_void {
        self.0
    }

    fn is_null(&self) -> bool {
        self.0.is_null()
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn last_os_error() -> io::Error {
    io::Error::last_os_error()
}

fn is_absolute_windows_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'\\' | b'/')
    {
        return false;
    }
    let normalized = path.replace('/', "\\");
    !normalized
        .split('\\')
        .skip(1)
        .any(|part| part == ".." || part == ".")
}

/// Writes the contract `result.json` plus optional diagnostics, then log line.
fn write_error(run_dir: &Path, job_id: Option<&str>, launcher_pid: u32, message: &str) -> i32 {
    let now = now_unix();
    let details = protocol::render_error_details(job_id, launcher_pid, now, message);
    if let Err(err) = protocol::write_json_atomic(run_dir, "result-details.json", &details) {
        eprintln!("argus-launcher: failed to write result-details.json: {err}");
    }
    let result = protocol::render_error_result_file();
    if let Err(err) = protocol::write_json_atomic(run_dir, "result.json", &result) {
        eprintln!("argus-launcher: failed to write result.json: {err}");
    }
    eprintln!("argus-launcher: {message}");
    1
}

fn write_success_result(run_dir: &Path, report: &RunReport) -> io::Result<()> {
    // Diagnostics are best effort; the contract result.json is mandatory.
    let details = protocol::render_result_details(report);
    if let Err(err) = protocol::write_json_atomic(run_dir, "result-details.json", &details) {
        eprintln!("argus-launcher: failed to write result-details.json: {err}");
    }
    let result = protocol::render_result_file(&report.outcome);
    protocol::write_json_atomic(run_dir, "result.json", &result)
}

fn verify_and_hash_sample(job: &Job) -> Result<String, String> {
    let wide = to_wide(&job.sample_path);
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err(format!(
            "sample file not found: {} ({})",
            job.sample_path,
            last_os_error()
        ));
    }
    if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(format!("sample path is a directory: {}", job.sample_path));
    }
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(format!(
            "sample path is a reparse point/symlink (rejected): {}",
            job.sample_path
        ));
    }

    let meta =
        fs::symlink_metadata(&job.sample_path).map_err(|e| format!("cannot stat sample: {e}"))?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err("sample is not a regular file".to_string());
    }

    let canonical = fs::canonicalize(&job.sample_path)
        .map_err(|e| format!("cannot canonicalize sample path: {e}"))?;
    let canonical_text = canonical.to_string_lossy();
    let trimmed = canonical_text
        .strip_prefix(r"\\?\")
        .unwrap_or(&canonical_text);
    if !trimmed.eq_ignore_ascii_case(&job.sample_path) {
        return Err(format!(
            "sample path resolves to an unexpected location: {trimmed}"
        ));
    }

    let mut file =
        fs::File::open(&job.sample_path).map_err(|e| format!("cannot open sample: {e}"))?;
    let digest =
        sha256::sha256_reader(&mut file).map_err(|e| format!("cannot hash sample: {e}"))?;
    let actual = sha256::hex(&digest);
    if let Some(expected) = &job.sample_sha256 {
        if &actual != expected {
            return Err(format!(
                "sample SHA-256 mismatch: expected {expected}, actual {actual}"
            ));
        }
    }
    Ok(actual)
}

fn active_processes(job_handle: &Handle) -> Option<u32> {
    let mut info: JobObjectBasicAccountingInformation = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        QueryInformationJobObject(
            job_handle.raw(),
            JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION_CLASS,
            &mut info as *mut JobObjectBasicAccountingInformation as *mut c_void,
            std::mem::size_of::<JobObjectBasicAccountingInformation>() as u32,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        None
    } else {
        Some(info.active_processes)
    }
}

fn terminate_job_and_wait(job_handle: &Handle, process: &Handle) {
    unsafe {
        TerminateJobObject(job_handle.raw(), 1);
        WaitForSingleObject(process.raw(), 5_000);
    }
}

fn resume_flag_ready(path: &Path) -> bool {
    match fs::read_to_string(path) {
        Ok(content) => content.trim() == RESUME_FLAG_CONTENT,
        Err(_) => false,
    }
}

pub fn run(args: Vec<String>) -> i32 {
    let mut run_dir_arg: Option<String> = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--run-dir" => {
                if idx + 1 >= args.len() {
                    eprintln!("argus-launcher: --run-dir requires a value");
                    return 2;
                }
                run_dir_arg = Some(args[idx + 1].clone());
                idx += 2;
            }
            "--help" | "-h" => {
                eprintln!("usage: argus-launcher [--run-dir <absolute-dir>] [--version]");
                return 0;
            }
            other => {
                eprintln!("argus-launcher: unknown argument '{other}'");
                return 2;
            }
        }
    }

    let launcher_pid = unsafe { GetCurrentProcessId() };
    let run_dir_str = run_dir_arg.unwrap_or_else(|| DEFAULT_RUN_DIR.to_string());
    if !is_absolute_windows_path(&run_dir_str) {
        eprintln!("argus-launcher: run dir must be an absolute Windows path");
        return 2;
    }
    let run_dir = PathBuf::from(&run_dir_str);
    if let Err(err) = fs::create_dir_all(&run_dir) {
        eprintln!("argus-launcher: cannot create run dir: {err}");
        return 1;
    }

    let job_bytes = match fs::read(run_dir.join("job.json")) {
        Ok(bytes) => bytes,
        Err(err) => {
            return write_error(
                &run_dir,
                None,
                launcher_pid,
                &format!("cannot read job.json: {err}"),
            );
        }
    };
    let job = match protocol::parse_job(&job_bytes) {
        Ok(job) => job,
        Err(err) => {
            return write_error(
                &run_dir,
                None,
                launcher_pid,
                &format!("invalid job.json: {err}"),
            );
        }
    };

    // Idempotency against duplicate task triggers within one disposable VM.
    if run_dir.join("result.json").exists() {
        let details_id = fs::read(run_dir.join("result-details.json"))
            .ok()
            .and_then(|bytes| protocol::read_details_job_id(&bytes));
        let same_job = match (&job.job_id, &details_id) {
            (None, _) => true,
            (Some(expected), Some(found)) => expected == found,
            (Some(_), None) => false,
        };
        if same_job {
            return 0;
        }
        return write_error(
            &run_dir,
            job.job_id.as_deref(),
            launcher_pid,
            "stale result.json for a different job_id; use a fresh VM overlay",
        );
    }
    if run_dir.join("started.json").exists() {
        return write_error(
            &run_dir,
            job.job_id.as_deref(),
            launcher_pid,
            "started.json already exists without a result; refusing to start the sample twice",
        );
    }

    let sample_sha256_actual = match verify_and_hash_sample(&job) {
        Ok(hash) => hash,
        Err(err) => {
            return write_error(&run_dir, job.job_id.as_deref(), launcher_pid, &err);
        }
    };

    let job_handle = Handle(unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) });
    if job_handle.is_null() {
        return write_error(
            &run_dir,
            job.job_id.as_deref(),
            launcher_pid,
            &format!("CreateJobObjectW failed: {}", last_os_error()),
        );
    }
    let mut limits: JobObjectExtendedLimitInformation = unsafe { std::mem::zeroed() };
    limits.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let set_ok = unsafe {
        SetInformationJobObject(
            job_handle.raw(),
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            &limits as *const JobObjectExtendedLimitInformation as *const c_void,
            std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
        )
    };
    if set_ok == 0 {
        return write_error(
            &run_dir,
            job.job_id.as_deref(),
            launcher_pid,
            &format!("SetInformationJobObject failed: {}", last_os_error()),
        );
    }

    let application_wide = to_wide(&job.sample_path);
    let command_line = format!("\"{}\"", job.sample_path);
    let mut command_wide = to_wide(&command_line);
    let cwd_wide = to_wide(SAMPLE_DIR);
    let mut startup: StartupInfoW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<StartupInfoW>() as u32;
    let mut process_info: ProcessInformation = unsafe { std::mem::zeroed() };

    let created = unsafe {
        CreateProcessW(
            application_wide.as_ptr(),
            command_wide.as_mut_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            CREATE_SUSPENDED,
            std::ptr::null_mut(),
            cwd_wide.as_ptr(),
            &startup,
            &mut process_info,
        )
    };
    if created == 0 {
        return write_error(
            &run_dir,
            job.job_id.as_deref(),
            launcher_pid,
            &format!("CreateProcessW failed: {}", last_os_error()),
        );
    }
    let process = Handle(process_info.h_process);
    let thread = Handle(process_info.h_thread);
    let pid = process_info.dw_process_id;

    let assigned = unsafe { AssignProcessToJobObject(job_handle.raw(), process.raw()) };
    if assigned == 0 {
        let err = last_os_error();
        unsafe {
            TerminateProcess(process.raw(), 1);
        }
        return write_error(
            &run_dir,
            job.job_id.as_deref(),
            launcher_pid,
            &format!("AssignProcessToJobObject failed: {err}"),
        );
    }

    let started_at = now_unix();
    let started_json = protocol::render_started(pid);
    if let Err(err) = protocol::write_json_atomic(&run_dir, "started.json", &started_json) {
        terminate_job_and_wait(&job_handle, &process);
        return write_error(
            &run_dir,
            job.job_id.as_deref(),
            launcher_pid,
            &format!("cannot write started.json: {err}"),
        );
    }

    // Wait for M2 to attach Frida and write resume.flag ("resume\n") after the
    // sample has been created suspended and started.json is visible.
    let resume_path = run_dir.join("resume.flag");
    let resume_deadline = Instant::now() + Duration::from_millis(job.resume_timeout_ms);
    loop {
        if resume_flag_ready(&resume_path) {
            break;
        }
        if Instant::now() >= resume_deadline {
            terminate_job_and_wait(&job_handle, &process);
            return write_error(
                &run_dir,
                job.job_id.as_deref(),
                launcher_pid,
                &format!(
                    "resume.flag not created with expected content 'resume' within {} ms; \
                     sample was terminated while suspended",
                    job.resume_timeout_ms
                ),
            );
        }
        thread::sleep(Duration::from_millis(RESUME_POLL_MS));
    }

    let resumed = unsafe { ResumeThread(thread.raw()) };
    drop(thread);
    if resumed == u32::MAX {
        let err = last_os_error();
        terminate_job_and_wait(&job_handle, &process);
        return write_error(
            &run_dir,
            job.job_id.as_deref(),
            launcher_pid,
            &format!("ResumeThread failed: {err}"),
        );
    }

    let run_start = Instant::now();
    let wait_result = unsafe { WaitForSingleObject(process.raw(), job.timeout_ms as u32) };
    let duration_ms = run_start.elapsed().as_millis() as u64;
    let ended_at = now_unix();

    let outcome = match wait_result {
        WAIT_OBJECT_0 => {
            let mut code: u32 = 0;
            if unsafe { GetExitCodeProcess(process.raw(), &mut code) } == 0 {
                RunOutcome::Error {
                    message: format!("GetExitCodeProcess failed: {}", last_os_error()),
                }
            } else {
                let mut orphaned = false;
                if job.child_grace_ms > 0 {
                    let grace_deadline = Instant::now() + Duration::from_millis(job.child_grace_ms);
                    loop {
                        match active_processes(&job_handle) {
                            Some(0) | None => break,
                            Some(_) => {
                                if Instant::now() >= grace_deadline {
                                    break;
                                }
                                thread::sleep(Duration::from_millis(50));
                            }
                        }
                    }
                }
                if let Some(remaining) = active_processes(&job_handle) {
                    if remaining > 0 {
                        orphaned = true;
                        unsafe {
                            TerminateJobObject(job_handle.raw(), 1);
                        }
                    }
                }
                RunOutcome::Exited {
                    exit_code: code as i32,
                    orphaned_children_terminated: orphaned,
                }
            }
        }
        WAIT_TIMEOUT => {
            terminate_job_and_wait(&job_handle, &process);
            let mut code: u32 = 0;
            let exit_code = if unsafe { GetExitCodeProcess(process.raw(), &mut code) } != 0 {
                Some(code as i32)
            } else {
                None
            };
            RunOutcome::TimedOut { exit_code }
        }
        WAIT_FAILED => RunOutcome::Error {
            message: format!("WaitForSingleObject failed: {}", last_os_error()),
        },
        other => RunOutcome::Error {
            message: format!("unexpected WaitForSingleObject result: {other}"),
        },
    };

    let report = RunReport {
        job,
        pid: Some(pid),
        launcher_pid,
        started_at_unix: Some(started_at),
        ended_at_unix: ended_at,
        duration_ms,
        sample_sha256_actual: Some(sample_sha256_actual),
        outcome,
    };
    if let Err(err) = write_success_result(&run_dir, &report) {
        eprintln!("argus-launcher: cannot write result files: {err}");
        return 1;
    }

    // Dropping job_handle applies KILL_ON_JOB_CLOSE to any lingering children.
    0
}
