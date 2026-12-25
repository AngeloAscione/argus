//! ARGUS Linux guest launcher.
//!
//! Runtime contract (paths under `/var/lib/argus/run` by default):
//!
//! * `job.json`: host-written `{"sample_path":"/home/argus/argus-sample.bin","timeout_seconds":N}`.
//! * `started.json`: launcher-written `{"pid":<u32>}` once the sample has
//!   completed `execve` and is stopped at its entry point via a ptrace
//!   exec trap (then detached with `SIGSTOP`).
//! * `resume.flag`: host-written `resume\n` after Frida attaches; the launcher
//!   checks that the trimmed content is exactly `resume`.
//! * `result.json`: launcher-written atomically
//!   `{"exit_code":<i32|null>,"timed_out":<bool>}`.
//! * `result-details.json`: optional diagnostics (host ignores it).
//!
//! The guest-side process is started with `CommandExt::pre_exec`, which runs
//! only async-signal-safe calls: `setpgid(0, 0)` (so the timeout can kill the
//! whole process group), `prctl(PR_SET_PDEATHSIG, SIGKILL)` and
//! `ptrace(PTRACE_TRACEME)`. The kernel reports the successful `execve` as a
//! `SIGTRAP` stop; the launcher detaches with a pending `SIGSTOP`, leaving the
//! real sample image stopped at its entry point so Frida can attach before the
//! first instruction. The launcher uses `fork(2)` + `CommandExt::exec()` instead
//! of `Command::spawn()` because the standard library's spawn blocks on its
//! CLOEXEC exec-error pipe until `execve` runs; with a stopped child that would
//! deadlock before `started.json` could be written.
//!
//! Exit code of the launcher: `0` when a result was handled (including sample
//! and resume timeouts), non-zero for launcher/protocol errors.

use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const LAUNCHER_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_RUN_DIR: &str = "/var/lib/argus/run";
pub const SAMPLE_ROOT: &str = "/home/argus";
pub const PAUSE_SHIM_PATH: &str = "/opt/argus/argus-pause.so";
pub const MAX_TIMEOUT_SECONDS: u64 = 86_400;
pub const DEFAULT_RESUME_TIMEOUT_SECONDS: u64 = 120;
pub const MAX_RESUME_TIMEOUT_SECONDS: u64 = 600;

const POLL_INTERVAL_MS: u64 = 10;
const STOP_TIMEOUT: Duration = Duration::from_secs(10);
const KILL_REAP_TIMEOUT: Duration = Duration::from_secs(10);
const JOB_SCHEMA_VERSION: &str = "1.0";

/// Exact host/guest `job.json` contract. Unknown fields are ignored for
/// forward compatibility; `sample_path` and `timeout_seconds` are required.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Job {
    pub sample_path: String,
    pub timeout_seconds: u64,
}

impl Job {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let job: Self = serde_json::from_slice(bytes)
            .map_err(|error| format!("job.json is invalid: {error}"))?;
        if job.sample_path.is_empty() {
            return Err("job.json: 'sample_path' must not be empty".to_string());
        }
        if job.timeout_seconds == 0 || job.timeout_seconds > MAX_TIMEOUT_SECONDS {
            return Err(format!(
                "job.json: 'timeout_seconds' must be between 1 and {MAX_TIMEOUT_SECONDS}"
            ));
        }
        Ok(job)
    }
}

/// Exact `started.json` contract.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StartedFile {
    pub pid: u32,
}

/// Exact `result.json` contract. `exit_code` is `None` (JSON `null`) when the
/// process was terminated by a signal (including timeout `SIGKILL`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResultFile {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
}

/// Launcher options. Production (`QGA` without arguments) uses the defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub run_dir: PathBuf,
    pub allow_test_paths: bool,
    pub resume_timeout_seconds: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            run_dir: PathBuf::from(DEFAULT_RUN_DIR),
            allow_test_paths: false,
            resume_timeout_seconds: DEFAULT_RESUME_TIMEOUT_SECONDS,
        }
    }
}

struct RunPaths {
    job: PathBuf,
    started: PathBuf,
    resume: PathBuf,
    result: PathBuf,
    details: PathBuf,
}

impl RunPaths {
    fn new(run_dir: &Path) -> Self {
        Self {
            job: run_dir.join("job.json"),
            started: run_dir.join("started.json"),
            resume: run_dir.join("resume.flag"),
            result: run_dir.join("result.json"),
            details: run_dir.join("result-details.json"),
        }
    }
}

#[derive(Debug, Default)]
struct Details {
    error: Option<String>,
    timed_out_reason: Option<String>,
    started_at_unix: Option<u64>,
}

/// Validates the untrusted `sample_path` from `job.json`.
///
/// The path must be absolute, must not contain `.`/`..` components or control
/// characters, must resolve (after symlink resolution) to a regular file, and
/// must be executable by the current user (`argus` in production). Unless
/// `allow_test_paths` is set, the canonical path must also live under
/// `/home/argus` (so symlinks cannot escape the sample directory). The sample
/// itself runs as `argus`, so the kernel enforces the same privilege boundary.
pub fn validate_sample_path(raw: &str, allow_test_paths: bool) -> Result<PathBuf, String> {
    if raw.is_empty() || raw.len() > 4096 {
        return Err("sample_path has an invalid length".to_string());
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("sample_path contains control characters".to_string());
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err("sample_path must be an absolute path".to_string());
    }
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(_) => {}
            Component::CurDir => {
                return Err("sample_path must not contain '.' components".to_string());
            }
            Component::ParentDir => {
                return Err("sample_path must not contain '..' components".to_string());
            }
            Component::Prefix(_) => return Err("sample_path has an invalid prefix".to_string()),
        }
    }
    if path == Path::new("/") {
        return Err("sample_path must not be the filesystem root".to_string());
    }

    let canonical = fs::canonicalize(path)
        .map_err(|error| format!("sample_path does not exist or cannot be resolved: {error}"))?;
    let metadata =
        fs::metadata(&canonical).map_err(|error| format!("cannot stat sample_path: {error}"))?;
    if !metadata.is_file() {
        return Err("sample_path must reference a regular file".to_string());
    }

    if !allow_test_paths {
        let root = fs::canonicalize(SAMPLE_ROOT)
            .map_err(|error| format!("cannot resolve sample root {SAMPLE_ROOT}: {error}"))?;
        if !canonical.starts_with(&root) || canonical == root {
            return Err(format!(
                "sample_path must be under {SAMPLE_ROOT} (got {})",
                canonical.display()
            ));
        }
    }

    let c_path = CString::new(canonical.as_os_str().as_bytes())
        .map_err(|_| "sample_path contains a NUL byte".to_string())?;
    // SAFETY: `c_path` is a valid NUL-terminated C string for the duration of the call.
    let accessible = unsafe { libc::access(c_path.as_ptr(), libc::X_OK) };
    if accessible != 0 {
        return Err(format!(
            "sample_path is not executable by the current user: {}",
            io::Error::last_os_error()
        ));
    }

    Ok(canonical)
}

/// Checks a `resume.flag` payload. The host writes `resume\n`; empty or
/// partially written files are ignored while the launcher keeps polling.
pub fn resume_flag_ready(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes)
        .map(|text| text.trim() == "resume")
        .unwrap_or(false)
}

fn wait_pause_ready(fd: i32, pid: libc::pid_t, deadline: Instant) -> Result<(), String> {
    loop {
        let mut poll_fd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll_fd is a valid single-entry pollfd array.
        let polled = unsafe { libc::poll(&mut poll_fd, 1, 50) };
        if polled > 0 {
            let mut byte = 0_u8;
            // SAFETY: read one byte from the launcher-owned handshake socket.
            let read_bytes = unsafe { libc::read(fd, (&mut byte as *mut u8).cast(), 1) };
            if read_bytes == 1 && byte == b'R' {
                return Ok(());
            }
            return Err("sample closed the pause handshake before main".to_string());
        }
        if polled < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(format!("pause handshake poll failed: {error}"));
        }
        let mut status = 0;
        // SAFETY: pid is our child and status is a valid output pointer.
        let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if waited == pid {
            return Err(format!(
                "sample exited before reaching main (exit_code={:?})",
                exit_code_from_status(status)
            ));
        }
        if Instant::now() >= deadline {
            return Err("sample did not reach the pause handshake".to_string());
        }
    }
}

fn write_pause_resume(fd: i32) -> Result<(), String> {
    let byte = b'G';
    loop {
        // SAFETY: write one byte to the launcher-owned handshake socket.
        let written = unsafe { libc::write(fd, (&byte as *const u8).cast(), 1) };
        if written == 1 {
            return Ok(());
        }
        if written < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(format!("cannot write pause handshake resume: {error}"));
        }
        return Err("short write on pause handshake socket".to_string());
    }
}

/// Runs one job. Returns `Ok(())` when the launcher handled the job and wrote
/// `result.json` (including sample/resume timeouts). Protocol or launcher
/// errors return `Err`; when possible an error `result.json` is written so a
/// host polling only the result file does not wait for its own deadline.
pub fn run(options: &Options) -> Result<(), String> {
    if options.resume_timeout_seconds == 0
        || options.resume_timeout_seconds > MAX_RESUME_TIMEOUT_SECONDS
    {
        return Err(format!(
            "resume timeout must be between 1 and {MAX_RESUME_TIMEOUT_SECONDS} seconds"
        ));
    }
    let run_dir = fs::canonicalize(&options.run_dir)
        .map_err(|error| format!("run directory {}: {error}", options.run_dir.display()))?;
    if !run_dir.is_dir() {
        return Err(format!(
            "run directory is not a directory: {}",
            run_dir.display()
        ));
    }
    let paths = RunPaths::new(&run_dir);

    if paths.result.exists() {
        eprintln!(
            "argus-launcher: {} already exists; not starting another job",
            paths.result.display()
        );
        return Ok(());
    }
    if paths.started.exists() {
        let message =
            "started.json exists without result.json; refusing to start a second job".to_string();
        let _ = write_outcome(
            &paths,
            None,
            &ResultFile {
                exit_code: None,
                timed_out: false,
            },
            Details {
                error: Some(message.clone()),
                ..Details::default()
            },
        );
        return Err(message);
    }

    // Host writes resume.flag only after started.json exists; anything left
    // over before a fresh job is stale.
    let _ = fs::remove_file(&paths.resume);
    let _ = fs::remove_file(&paths.details);

    let job_bytes = match fs::read(&paths.job) {
        Ok(bytes) => bytes,
        Err(error) => {
            let message = format!("cannot read {}: {error}", paths.job.display());
            let _ = write_outcome(
                &paths,
                None,
                &ResultFile {
                    exit_code: None,
                    timed_out: false,
                },
                Details {
                    error: Some(message.clone()),
                    ..Details::default()
                },
            );
            return Err(message);
        }
    };
    let job = match Job::parse(&job_bytes) {
        Ok(job) => job,
        Err(message) => {
            let _ = write_outcome(
                &paths,
                None,
                &ResultFile {
                    exit_code: None,
                    timed_out: false,
                },
                Details {
                    error: Some(message.clone()),
                    ..Details::default()
                },
            );
            return Err(message);
        }
    };
    let sample = match validate_sample_path(&job.sample_path, options.allow_test_paths) {
        Ok(sample) => sample,
        Err(message) => {
            let _ = write_outcome(
                &paths,
                None,
                &ResultFile {
                    exit_code: None,
                    timed_out: false,
                },
                Details {
                    error: Some(message.clone()),
                    ..Details::default()
                },
            );
            return Err(message);
        }
    };

    // Prepare the command before fork. In the child only the pre_exec closure
    // and execve run; the closure only calls async-signal-safe libc functions.
    let sample_dir = sample.parent().unwrap_or_else(|| Path::new("/"));
    let pause_shim_path = std::env::var_os("ARGUS_PAUSE_SHIM_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(PAUSE_SHIM_PATH));
    let pause_shim = pause_shim_path.as_path();
    let use_preload_shim = pause_shim.is_file();
    let mut command = Command::new(&sample);
    let mut handshake_parent_fd: Option<i32> = None;
    let mut handshake_child_fd: Option<i32> = None;
    if use_preload_shim {
        let mut fds = [0_i32; 2];
        // SAFETY: socketpair fills the two descriptors on success.
        let created =
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
        if created != 0 {
            let message = format!(
                "cannot create pause socketpair: {}",
                io::Error::last_os_error()
            );
            let _ = write_outcome(
                &paths,
                None,
                &ResultFile {
                    exit_code: None,
                    timed_out: false,
                },
                Details {
                    error: Some(message.clone()),
                    ..Details::default()
                },
            );
            return Err(message);
        }
        // Move the child endpoint to a high descriptor so sample fds cannot
        // collide with it, and keep it non-CLOEXEC so exec inherits it.
        // SAFETY: fds[1] is a valid descriptor owned by this process.
        let high = unsafe { libc::fcntl(fds[1], libc::F_DUPFD, 200) };
        // SAFETY: close the original endpoint after duplication.
        unsafe {
            libc::close(fds[1]);
        }
        if high < 0 {
            // SAFETY: close remaining endpoint on failure.
            unsafe {
                libc::close(fds[0]);
            }
            let message = format!("cannot duplicate pause fd: {}", io::Error::last_os_error());
            let _ = write_outcome(
                &paths,
                None,
                &ResultFile {
                    exit_code: None,
                    timed_out: false,
                },
                Details {
                    error: Some(message.clone()),
                    ..Details::default()
                },
            );
            return Err(message);
        }
        command.env("LD_PRELOAD", pause_shim);
        command.env("ARGUS_PAUSE_FD", high.to_string());
        handshake_parent_fd = Some(fds[0]);
        handshake_child_fd = Some(high);
    }
    command
        .current_dir(sample_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let parent_fd_to_close = handshake_parent_fd;
    // SAFETY: the closure runs between fork and execve in the child and only
    // invokes async-signal-safe syscalls (`setpgid`, `prctl`, `close`, `ptrace`).
    unsafe {
        command.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            // Do not leave the sample (or its process group) behind if the
            // launcher process dies unexpectedly.
            let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            if let Some(fd) = parent_fd_to_close {
                libc::close(fd);
            }
            if !use_preload_shim
                && libc::ptrace(
                    libc::PTRACE_TRACEME,
                    0,
                    std::ptr::null_mut::<libc::c_void>(),
                    std::ptr::null_mut::<libc::c_void>(),
                ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    // SAFETY: single-threaded launcher; the child calls `CommandExt::exec`,
    // which runs `pre_exec` (SIGSTOP) and then execvp, exiting via `_exit` on
    // failure without running Rust destructors.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        // SAFETY: close both launcher-owned handshake endpoints on failure.
        unsafe {
            if let Some(fd) = handshake_parent_fd {
                libc::close(fd);
            }
            if let Some(fd) = handshake_child_fd {
                libc::close(fd);
            }
        }
        let message = format!("fork failed: {}", io::Error::last_os_error());
        let _ = write_outcome(
            &paths,
            None,
            &ResultFile {
                exit_code: None,
                timed_out: false,
            },
            Details {
                error: Some(message.clone()),
                ..Details::default()
            },
        );
        return Err(message);
    }
    if pid == 0 {
        let _ = command.exec();
        // SAFETY: async-signal-safe immediate exit in the forked child.
        unsafe { libc::_exit(127) };
    }
    if let Some(fd) = handshake_child_fd {
        // SAFETY: close the parent's copy of the child endpoint; the child
        // inherited its own high-numbered copy across exec.
        unsafe {
            libc::close(fd);
        }
    }

    // Wait for the child to reach the pause handshake (shim) or the ptrace
    // stop (fallback) before publishing started.json.
    let mut status: libc::c_int = 0;
    let stop_deadline = Instant::now() + STOP_TIMEOUT;
    if use_preload_shim {
        let parent_fd = match handshake_parent_fd {
            Some(fd) => fd,
            None => {
                let message = "pause handshake descriptor missing".to_string();
                kill_process_group(pid as u32);
                let reaped = reap_deadline(pid as u32, Duration::from_secs(2));
                let _ = write_outcome(
                    &paths,
                    Some(pid as u32),
                    &ResultFile {
                        exit_code: reaped.and_then(exit_code_from_status),
                        timed_out: false,
                    },
                    Details {
                        error: Some(message.clone()),
                        ..Details::default()
                    },
                );
                return Err(message);
            }
        };
        if let Err(message) = wait_pause_ready(parent_fd, pid, stop_deadline) {
            kill_process_group(pid as u32);
            let reaped = reap_deadline(pid as u32, Duration::from_secs(2));
            // SAFETY: close parent handshake endpoint after failure.
            unsafe {
                libc::close(parent_fd);
            }
            let _ = write_outcome(
                &paths,
                Some(pid as u32),
                &ResultFile {
                    exit_code: reaped.and_then(exit_code_from_status),
                    timed_out: false,
                },
                Details {
                    error: Some(message.clone()),
                    ..Details::default()
                },
            );
            return Err(message);
        }
    } else {
        // Wait for the ptrace exec trap (or fallback shim absent).
        loop {
            // SAFETY: `pid` is our child and `status` is a valid output pointer.
            let waited =
                unsafe { libc::waitpid(pid, &mut status, libc::WUNTRACED | libc::WNOHANG) };
            if waited == pid {
                if libc::WIFSTOPPED(status) {
                    break;
                }
                if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                    let exit_code = exit_code_from_status(status);
                    let message = format!(
                        "sample exited before entering the suspended state (exit_code={exit_code:?})"
                    );
                    let _ = write_outcome(
                        &paths,
                        None,
                        &ResultFile {
                            exit_code,
                            timed_out: false,
                        },
                        Details {
                            error: Some(message.clone()),
                            ..Details::default()
                        },
                    );
                    return Err(message);
                }
            } else if waited < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                let message = format!("waitpid failed while waiting for SIGSTOP: {error}");
                let _ = write_outcome(
                    &paths,
                    None,
                    &ResultFile {
                        exit_code: None,
                        timed_out: false,
                    },
                    Details {
                        error: Some(message.clone()),
                        ..Details::default()
                    },
                );
                return Err(message);
            }
            if Instant::now() >= stop_deadline {
                kill_process_group(pid as u32);
                let reaped = reap_deadline(pid as u32, Duration::from_secs(2));
                let message = "sample did not enter the suspended state".to_string();
                let _ = write_outcome(
                    &paths,
                    Some(pid as u32),
                    &ResultFile {
                        exit_code: reaped.and_then(exit_code_from_status),
                        timed_out: false,
                    },
                    Details {
                        error: Some(message.clone()),
                        ..Details::default()
                    },
                );
                return Err(message);
            }
            sleep(Duration::from_millis(1));
        }

        if !use_preload_shim {
            // Fallback (host tests / missing shim): the child is stopped by the
            // ptrace exec trap with the sample image mapped. Detach with a pending
            // SIGSTOP so Frida can attach without the launcher remaining tracer.
            // SAFETY: `pid` is our traced child; `SIGSTOP` is delivered on detach.
            let detached = unsafe {
                libc::ptrace(
                    libc::PTRACE_DETACH,
                    pid,
                    std::ptr::null_mut::<libc::c_void>(),
                    libc::SIGSTOP as usize as *mut libc::c_void,
                )
            };
            if detached != 0 {
                let error = io::Error::last_os_error();
                kill_process_group(pid as u32);
                let reaped = reap_deadline(pid as u32, Duration::from_secs(2));
                let message = format!("cannot detach ptrace after execve: {error}");
                let _ = write_outcome(
                    &paths,
                    Some(pid as u32),
                    &ResultFile {
                        exit_code: reaped.and_then(exit_code_from_status),
                        timed_out: false,
                    },
                    Details {
                        error: Some(message.clone()),
                        ..Details::default()
                    },
                );
                return Err(message);
            }
            // Consume the post-detach SIGSTOP notification before publishing
            // started.json so the host never observes a partially stopped target.
            let stop_deadline = Instant::now() + STOP_TIMEOUT;
            loop {
                // SAFETY: `pid` is our child and `status` is a valid output pointer.
                let waited =
                    unsafe { libc::waitpid(pid, &mut status, libc::WUNTRACED | libc::WNOHANG) };
                if waited == pid {
                    if libc::WIFSTOPPED(status) {
                        break;
                    }
                    if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                        let exit_code = exit_code_from_status(status);
                        let message = format!(
                            "sample exited while being suspended after execve (exit_code={exit_code:?})"
                        );
                        let _ = write_outcome(
                            &paths,
                            None,
                            &ResultFile {
                                exit_code,
                                timed_out: false,
                            },
                            Details {
                                error: Some(message.clone()),
                                started_at_unix: Some(unix_now()),
                                ..Details::default()
                            },
                        );
                        return Err(message);
                    }
                } else if waited < 0 {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    let message = format!("waitpid failed after ptrace detach: {error}");
                    kill_process_group(pid as u32);
                    let reaped = reap_deadline(pid as u32, Duration::from_secs(2));
                    let _ = write_outcome(
                        &paths,
                        Some(pid as u32),
                        &ResultFile {
                            exit_code: reaped.and_then(exit_code_from_status),
                            timed_out: false,
                        },
                        Details {
                            error: Some(message.clone()),
                            ..Details::default()
                        },
                    );
                    return Err(message);
                }
                if Instant::now() >= stop_deadline {
                    kill_process_group(pid as u32);
                    let reaped = reap_deadline(pid as u32, Duration::from_secs(2));
                    let message = "sample did not remain stopped after execve".to_string();
                    let _ = write_outcome(
                        &paths,
                        Some(pid as u32),
                        &ResultFile {
                            exit_code: reaped.and_then(exit_code_from_status),
                            timed_out: false,
                        },
                        Details {
                            error: Some(message.clone()),
                            ..Details::default()
                        },
                    );
                    return Err(message);
                }
                sleep(Duration::from_millis(1));
            }
        }
    }

    let sample_pid = pid as u32;
    let started_at_unix = unix_now();
    let started = StartedFile { pid: sample_pid };
    if let Err(error) = write_json_line(&paths.started, &started) {
        kill_process_group(sample_pid);
        let _ = reap_deadline(sample_pid, Duration::from_secs(5));
        let message = format!("cannot write {}: {error}", paths.started.display());
        let _ = write_outcome(
            &paths,
            Some(sample_pid),
            &ResultFile {
                exit_code: None,
                timed_out: false,
            },
            Details {
                error: Some(message.clone()),
                started_at_unix: Some(started_at_unix),
                ..Details::default()
            },
        );
        return Err(message);
    }

    // Wait for the host to attach instrumentation and write resume.flag.
    let resume_deadline = Instant::now() + Duration::from_secs(options.resume_timeout_seconds);
    loop {
        if let Ok(bytes) = fs::read(&paths.resume)
            && resume_flag_ready(&bytes)
        {
            break;
        }

        // If the suspended child is killed externally, report its status
        // instead of waiting for resume until the deadline.
        // SAFETY: `pid` is our child and `status` is a valid output pointer.
        let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if waited == pid {
            let exit_code = exit_code_from_status(status);
            write_outcome(
                &paths,
                Some(sample_pid),
                &ResultFile {
                    exit_code,
                    timed_out: false,
                },
                Details {
                    error: Some("sample exited before resume.flag".to_string()),
                    timed_out_reason: None,
                    started_at_unix: Some(started_at_unix),
                },
            )?;
            return Ok(());
        }
        if waited < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            let message = format!("waitpid failed while waiting for resume.flag: {error}");
            kill_process_group(sample_pid);
            let reaped = reap_deadline(sample_pid, KILL_REAP_TIMEOUT);
            let _ = write_outcome(
                &paths,
                Some(sample_pid),
                &ResultFile {
                    exit_code: reaped.and_then(exit_code_from_status),
                    timed_out: false,
                },
                Details {
                    error: Some(message.clone()),
                    started_at_unix: Some(started_at_unix),
                    ..Details::default()
                },
            );
            return Err(message);
        }

        if Instant::now() >= resume_deadline {
            kill_process_group(sample_pid);
            let reaped = reap_deadline(sample_pid, KILL_REAP_TIMEOUT);
            let result = ResultFile {
                exit_code: reaped.and_then(exit_code_from_status),
                timed_out: true,
            };
            write_outcome(
                &paths,
                Some(sample_pid),
                &result,
                Details {
                    error: None,
                    timed_out_reason: Some(format!(
                        "resume.flag not written within {}s",
                        options.resume_timeout_seconds
                    )),
                    started_at_unix: Some(started_at_unix),
                },
            )?;
            return Ok(());
        }
        sleep(Duration::from_millis(POLL_INTERVAL_MS));
    }

    // Resume the sample now that the host has instrumented it.
    let resume_result = if let Some(parent_fd) = handshake_parent_fd.take() {
        let result = write_pause_resume(parent_fd);
        // SAFETY: close the parent endpoint after sending resume.
        unsafe {
            libc::close(parent_fd);
        }
        result
    } else {
        // SAFETY: `pid` is our child; SIGCONT is safe if it already exited.
        let cont = unsafe { libc::kill(pid, libc::SIGCONT) };
        if cont == 0 {
            Ok(())
        } else {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ESRCH) {
                Ok(())
            } else {
                Err(format!("cannot resume sample: {error}"))
            }
        }
    };
    if let Err(message) = resume_result {
        kill_process_group(sample_pid);
        let reaped = reap_deadline(sample_pid, KILL_REAP_TIMEOUT);
        let _ = write_outcome(
            &paths,
            Some(sample_pid),
            &ResultFile {
                exit_code: reaped.and_then(exit_code_from_status),
                timed_out: false,
            },
            Details {
                error: Some(message.clone()),
                started_at_unix: Some(started_at_unix),
                ..Details::default()
            },
        );
        return Err(message);
    }

    // Enforce the sample timeout.
    let timeout_deadline = Instant::now() + Duration::from_secs(job.timeout_seconds);
    let (timed_out, final_status) = loop {
        // SAFETY: `pid` is our child and `status` is a valid output pointer.
        let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if waited == pid {
            break (false, Some(status));
        }
        if waited < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            let message = format!("waitpid failed while waiting for sample exit: {error}");
            let _ = write_outcome(
                &paths,
                Some(sample_pid),
                &ResultFile {
                    exit_code: None,
                    timed_out: false,
                },
                Details {
                    error: Some(message.clone()),
                    started_at_unix: Some(started_at_unix),
                    ..Details::default()
                },
            );
            return Err(message);
        }
        if Instant::now() >= timeout_deadline {
            kill_process_group(sample_pid);
            break (true, reap_deadline(sample_pid, KILL_REAP_TIMEOUT));
        }
        sleep(Duration::from_millis(POLL_INTERVAL_MS));
    };

    let result = ResultFile {
        exit_code: final_status.and_then(exit_code_from_status),
        timed_out,
    };
    write_outcome(
        &paths,
        Some(sample_pid),
        &result,
        Details {
            timed_out_reason: timed_out.then(|| format!("timeout after {}s", job.timeout_seconds)),
            started_at_unix: Some(started_at_unix),
            ..Details::default()
        },
    )?;
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn exit_code_from_status(status: libc::c_int) -> Option<i32> {
    if libc::WIFEXITED(status) {
        Some(libc::WEXITSTATUS(status))
    } else {
        None
    }
}

fn kill_process_group(pid: u32) {
    let pgid = -(pid as i32);
    // SAFETY: plain kill(2) on our child's process group and PID; errors
    // (already exited) are ignored.
    unsafe {
        let _ = libc::kill(pgid, libc::SIGKILL);
        let _ = libc::kill(pid as i32, libc::SIGKILL);
    }
}

fn reap_deadline(pid: u32, timeout: Duration) -> Option<libc::c_int> {
    let deadline = Instant::now() + timeout;
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: `pid` is our child and `status` is a valid output pointer.
        let waited = unsafe { libc::waitpid(pid as i32, &mut status, libc::WNOHANG) };
        if waited == pid as i32 {
            return Some(status);
        }
        if waited < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return None;
        }
        if Instant::now() >= deadline {
            return None;
        }
        sleep(Duration::from_millis(POLL_INTERVAL_MS));
    }
}

fn json_line<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let mut bytes =
        serde_json::to_vec(value).map_err(|error| format!("cannot encode JSON: {error}"))?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn write_json_line<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    let bytes = json_line(value).map_err(io::Error::other)?;
    write_atomic(path, &bytes)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?
        .to_string_lossy();
    let temp = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&temp);
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn write_outcome(
    paths: &RunPaths,
    pid: Option<u32>,
    result: &ResultFile,
    details: Details,
) -> Result<(), String> {
    let details_value = serde_json::json!({
        "schema_version": JOB_SCHEMA_VERSION,
        "type": "argus.launcher.result.details",
        "launcher_version": LAUNCHER_VERSION,
        "launcher_pid": std::process::id(),
        "pid": pid,
        "error": details.error,
        "timed_out_reason": details.timed_out_reason,
        "started_at_unix": details.started_at_unix,
        "finished_at_unix": unix_now(),
    });
    // Diagnostics are best-effort; result.json is the contract file.
    if let Ok(bytes) = json_line(&details_value) {
        let _ = write_atomic(&paths.details, &bytes);
    }
    write_json_line(&paths.result, result)
        .map_err(|error| format!("cannot write {}: {error}", paths.result.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_job_and_rejects_bad_timeouts() {
        let job =
            Job::parse(br#"{"sample_path":"/home/argus/argus-sample.bin","timeout_seconds":30}"#)
                .expect("valid job");
        assert_eq!(job.sample_path, "/home/argus/argus-sample.bin");
        assert_eq!(job.timeout_seconds, 30);

        assert!(Job::parse(br#"{"sample_path":"/x","timeout_seconds":0}"#).is_err());
        assert!(Job::parse(br#"{"sample_path":"/x","timeout_seconds":999999}"#).is_err());
        assert!(Job::parse(br#"{"sample_path":"","timeout_seconds":1}"#).is_err());
        assert!(Job::parse(br#"{"timeout_seconds":1}"#).is_err());
        assert!(Job::parse(br#"{"sample_path":"/x"}"#).is_err());
    }

    #[test]
    fn resume_flag_requires_resume_content() {
        assert!(resume_flag_ready(b"resume\n"));
        assert!(resume_flag_ready(b"resume"));
        assert!(resume_flag_ready(b"  resume \r\n"));
        assert!(!resume_flag_ready(b""));
        assert!(!resume_flag_ready(b"res"));
        assert!(!resume_flag_ready(b"nope\n"));
    }

    #[test]
    fn result_json_matches_contract_shape() {
        let exited = json_line(&ResultFile {
            exit_code: Some(3),
            timed_out: false,
        })
        .expect("encode");
        let parsed: serde_json::Value = serde_json::from_slice(&exited).expect("parse");
        assert_eq!(parsed["exit_code"], 3);
        assert_eq!(parsed["timed_out"], false);
        assert_eq!(parsed.as_object().map(|map| map.len()), Some(2));

        let signaled = json_line(&ResultFile {
            exit_code: None,
            timed_out: true,
        })
        .expect("encode");
        let parsed: serde_json::Value = serde_json::from_slice(&signaled).expect("parse");
        assert!(parsed["exit_code"].is_null());
        assert_eq!(parsed["timed_out"], true);

        let started = json_line(&StartedFile { pid: 4242 }).expect("encode");
        let parsed: serde_json::Value = serde_json::from_slice(&started).expect("parse");
        assert_eq!(parsed, serde_json::json!({"pid": 4242}));
    }
}
