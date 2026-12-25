//! End-to-end tests for the Linux launcher binary on a normal Linux host.
//!
//! Tests use `--allow-test-paths` and temporary run directories; the production
//! confinement to `/home/argus` is exercised separately.

use argus_launcher::{Job, ResultFile, StartedFile};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_argus-launcher");
static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "argus-launcher-test-{}-{}-{}",
            name,
            std::process::id(),
            unique
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_job(run_dir: &Path, sample_path: &str, timeout_seconds: u64) {
    let job = serde_json::json!({
        "sample_path": sample_path,
        "timeout_seconds": timeout_seconds,
    });
    fs::write(
        run_dir.join("job.json"),
        serde_json::to_vec(&job).expect("encode job"),
    )
    .expect("write job.json");
}

fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).expect("write script");
    let mut perms = fs::metadata(&path).expect("stat script").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).expect("chmod script");
    path
}

fn spawn_launcher(run_dir: &Path, allow_test_paths: bool, resume_timeout: u64) -> Child {
    let mut command = Command::new(BIN);
    command
        .arg("--run-dir")
        .arg(run_dir)
        .arg("--resume-timeout-seconds")
        .arg(resume_timeout.to_string());
    if allow_test_paths {
        command.arg("--allow-test-paths");
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn launcher")
}

fn wait_for_file(path: &Path, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(text) = fs::read_to_string(path)
            && !text.trim().is_empty()
        {
            return text;
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for {}", path.display());
        }
        sleep(Duration::from_millis(10));
    }
}

fn wait_for_started(run_dir: &Path, timeout: Duration) -> StartedFile {
    let text = wait_for_file(&run_dir.join("started.json"), timeout);
    serde_json::from_str(&text).expect("started.json is valid JSON")
}

fn wait_for_result(run_dir: &Path, timeout: Duration) -> ResultFile {
    let text = wait_for_file(&run_dir.join("result.json"), timeout);
    serde_json::from_str(&text).expect("result.json is valid JSON")
}

fn wait_child(mut child: Child, timeout: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("try_wait launcher") {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("launcher did not exit within {timeout:?}");
        }
        sleep(Duration::from_millis(10));
    }
}

fn resume(run_dir: &Path) {
    fs::write(run_dir.join("resume.flag"), b"resume\n").expect("write resume.flag");
}

fn pid_alive(pid: u32) -> bool {
    // SAFETY: kill(pid, 0) only probes existence; errors are expected.
    unsafe { libc::kill(pid as i32, 0) == 0 }
}

#[test]
fn runs_true_and_reports_zero_exit() {
    let temp = TempDir::new("true");
    let run_dir = temp.path();
    write_job(run_dir, "/bin/true", 10);

    let child = spawn_launcher(run_dir, true, 5);
    let started = wait_for_started(run_dir, Duration::from_secs(5));
    assert!(started.pid > 0);
    resume(run_dir);

    let result = wait_for_result(run_dir, Duration::from_secs(5));
    assert_eq!(
        result,
        ResultFile {
            exit_code: Some(0),
            timed_out: false
        }
    );
    let status = wait_child(child, Duration::from_secs(5));
    assert_eq!(status.code(), Some(0));
}

#[test]
fn reports_nonzero_exit_code() {
    let temp = TempDir::new("exit42");
    let script = write_script(temp.path(), "exit42.sh", "#!/bin/sh\nexit 42\n");
    let run_dir = temp.path().join("run");
    fs::create_dir_all(&run_dir).expect("run dir");
    write_job(&run_dir, script.to_str().expect("utf8"), 10);

    let child = spawn_launcher(&run_dir, true, 5);
    let _started = wait_for_started(&run_dir, Duration::from_secs(5));
    resume(&run_dir);

    let result = wait_for_result(&run_dir, Duration::from_secs(5));
    assert_eq!(
        result,
        ResultFile {
            exit_code: Some(42),
            timed_out: false
        }
    );
    assert_eq!(wait_child(child, Duration::from_secs(5)).code(), Some(0));
}

#[test]
fn timeout_kills_sample_and_reports_timed_out() {
    let temp = TempDir::new("timeout");
    let script = write_script(temp.path(), "sleep.sh", "#!/bin/sh\nexec sleep 30\n");
    let run_dir = temp.path().join("run");
    fs::create_dir_all(&run_dir).expect("run dir");
    write_job(&run_dir, script.to_str().expect("utf8"), 1);

    let child = spawn_launcher(&run_dir, true, 5);
    let started = wait_for_started(&run_dir, Duration::from_secs(5));
    resume(&run_dir);

    let result = wait_for_result(&run_dir, Duration::from_secs(8));
    assert_eq!(
        result,
        ResultFile {
            exit_code: None,
            timed_out: true
        }
    );
    assert_eq!(wait_child(child, Duration::from_secs(5)).code(), Some(0));
    assert!(
        !pid_alive(started.pid),
        "timed-out sample PID {} is still alive",
        started.pid
    );
    let details = fs::read_to_string(run_dir.join("result-details.json")).expect("details");
    assert!(details.contains("timeout after 1s"));
}

#[test]
fn resume_timeout_kills_suspended_sample() {
    let temp = TempDir::new("resume-timeout");
    let script = write_script(temp.path(), "sleep.sh", "#!/bin/sh\nexec sleep 30\n");
    let run_dir = temp.path().join("run");
    fs::create_dir_all(&run_dir).expect("run dir");
    write_job(&run_dir, script.to_str().expect("utf8"), 30);

    let child = spawn_launcher(&run_dir, true, 1);
    let started = wait_for_started(&run_dir, Duration::from_secs(5));

    // Never write resume.flag: the bounded wait must kill the stopped sample.
    let result = wait_for_result(&run_dir, Duration::from_secs(8));
    assert_eq!(
        result,
        ResultFile {
            exit_code: None,
            timed_out: true
        }
    );
    assert_eq!(wait_child(child, Duration::from_secs(5)).code(), Some(0));
    assert!(
        !pid_alive(started.pid),
        "suspended sample PID {} is still alive",
        started.pid
    );
    let details = fs::read_to_string(run_dir.join("result-details.json")).expect("details");
    assert!(details.contains("resume.flag not written"));
}

#[test]
fn ignores_empty_resume_flag_until_resume_content_arrives() {
    let temp = TempDir::new("partial-resume");
    let run_dir = temp.path().join("run");
    fs::create_dir_all(&run_dir).expect("run dir");
    write_job(&run_dir, "/bin/true", 10);

    let child = spawn_launcher(&run_dir, true, 5);
    let started = wait_for_started(&run_dir, Duration::from_secs(5));

    // Simulate a partial/empty host write: the launcher must not resume yet.
    fs::write(run_dir.join("resume.flag"), b"").expect("write empty resume.flag");
    sleep(Duration::from_millis(150));
    assert!(
        !run_dir.join("result.json").exists(),
        "empty resume.flag must not resume the sample"
    );
    assert!(pid_alive(started.pid));

    resume(&run_dir);
    let result = wait_for_result(&run_dir, Duration::from_secs(5));
    assert_eq!(result.exit_code, Some(0));
    assert!(!result.timed_out);
    assert_eq!(wait_child(child, Duration::from_secs(5)).code(), Some(0));
}

#[test]
fn rejects_relative_parent_and_outside_sample_paths() {
    let temp = TempDir::new("paths");

    // Relative path (even with --allow-test-paths).
    let run_dir = temp.path().join("run-relative");
    fs::create_dir_all(&run_dir).expect("run dir");
    write_job(&run_dir, "bin/true", 1);
    let output = Command::new(BIN)
        .arg("--run-dir")
        .arg(&run_dir)
        .arg("--allow-test-paths")
        .output()
        .expect("run launcher");
    assert!(!output.status.success());
    let result: ResultFile =
        serde_json::from_slice(&fs::read(run_dir.join("result.json")).expect("result"))
            .expect("json");
    assert_eq!(
        result,
        ResultFile {
            exit_code: None,
            timed_out: false
        }
    );
    assert!(!run_dir.join("started.json").exists());

    // Parent traversal component.
    let run_dir = temp.path().join("run-parent");
    fs::create_dir_all(&run_dir).expect("run dir");
    write_job(&run_dir, "/tmp/../bin/true", 1);
    let output = Command::new(BIN)
        .arg("--run-dir")
        .arg(&run_dir)
        .arg("--allow-test-paths")
        .output()
        .expect("run launcher");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("'..'"), "stderr: {stderr}");

    // Outside /home/argus without --allow-test-paths.
    let run_dir = temp.path().join("run-outside");
    fs::create_dir_all(&run_dir).expect("run dir");
    write_job(&run_dir, "/bin/true", 1);
    let output = Command::new(BIN)
        .arg("--run-dir")
        .arg(&run_dir)
        .output()
        .expect("run launcher");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("/home/argus"), "stderr: {stderr}");
    assert!(run_dir.join("result.json").exists());

    // Non-executable regular file.
    let run_dir = temp.path().join("run-noexec");
    fs::create_dir_all(&run_dir).expect("run dir");
    let plain = temp.path().join("plain.txt");
    fs::write(&plain, b"not executable").expect("write plain");
    write_job(&run_dir, plain.to_str().expect("utf8"), 1);
    let output = Command::new(BIN)
        .arg("--run-dir")
        .arg(&run_dir)
        .arg("--allow-test-paths")
        .output()
        .expect("run launcher");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("not executable"), "stderr: {stderr}");
}

#[test]
fn existing_result_is_not_rerun() {
    let temp = TempDir::new("existing-result");
    let run_dir = temp.path();
    write_job(run_dir, "/bin/true", 1);
    let existing = ResultFile {
        exit_code: Some(7),
        timed_out: false,
    };
    fs::write(
        run_dir.join("result.json"),
        serde_json::to_vec(&existing).expect("encode"),
    )
    .expect("write result");

    let output = Command::new(BIN)
        .arg("--run-dir")
        .arg(run_dir)
        .arg("--allow-test-paths")
        .output()
        .expect("run launcher");
    assert!(output.status.success());
    assert!(!run_dir.join("started.json").exists());
    let after: ResultFile =
        serde_json::from_slice(&fs::read(run_dir.join("result.json")).expect("result"))
            .expect("json");
    assert_eq!(after, existing);
}

#[test]
fn job_and_cli_basics() {
    let job = Job::parse(
        br#"{"sample_path":"/home/argus/argus-sample.bin","timeout_seconds":5,"extra":1}"#,
    )
    .expect("job with unknown field accepted");
    assert_eq!(job.timeout_seconds, 5);

    let output = Command::new(BIN)
        .arg("--version")
        .output()
        .expect("version");
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains(argus_launcher::LAUNCHER_VERSION));

    let output = Command::new(BIN).arg("--bogus").output().expect("bogus");
    assert_eq!(output.status.code(), Some(2));
}
