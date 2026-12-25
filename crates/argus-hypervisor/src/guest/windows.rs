use super::{
    GuestAdapter, GuestExecResult, GuestSession, LauncherResult, LauncherStarted, extract_sha256,
    launcher_job, setting, wait_for_guest_json,
};
use argus_domain::{
    CollectedArtifact, ExecutionReceipt, HypervisorError, SampleLaunch, SampleSha256,
};
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;
use time::OffsetDateTime;

const TASK_NAME: &str = "ArgusLauncher";
const JOB_PATH: &str = r"C:\ProgramData\ARGUS\run\job.json";
const STARTED_PATH: &str = r"C:\ProgramData\ARGUS\run\started.json";
const RESUME_PATH: &str = r"C:\ProgramData\ARGUS\run\resume.flag";
const RESULT_PATH: &str = r"C:\ProgramData\ARGUS\run\result.json";
const SAMPLE_PATH: &str = r"C:\Users\Public\Downloads\argus-sample.bin";
const MARKER_PATH: &str = r"C:\ProgramData\ARGUS\image-id.txt";
const SYSMON_EXPORT_PATH: &str = r"C:\ProgramData\ARGUS\out\sysmon.evtx";
const LAUNCH_TIMEOUT: Duration = Duration::from_secs(30);
const EXEC_TIMEOUT: Duration = Duration::from_secs(15);
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(60);

/// Guest adapter for the Windows Golden Image.
#[derive(Debug, Clone)]
pub struct WindowsGuest {
    task_name: String,
    job_path: String,
    started_path: String,
    resume_path: String,
    result_path: String,
    sample_path: String,
    marker_path: String,
    sysmon_export_path: String,
}

impl WindowsGuest {
    /// Creates an adapter from profile-specific settings.
    pub fn from_settings(settings: &BTreeMap<String, String>) -> Self {
        Self {
            task_name: setting(settings, "launcher_task_name", TASK_NAME),
            job_path: setting(settings, "launcher_job_path", JOB_PATH),
            started_path: setting(settings, "launcher_started_path", STARTED_PATH),
            resume_path: setting(settings, "launcher_resume_path", RESUME_PATH),
            result_path: setting(settings, "launcher_result_path", RESULT_PATH),
            sample_path: setting(settings, "guest_sample_path", SAMPLE_PATH),
            marker_path: setting(settings, "image_marker_path", MARKER_PATH),
            sysmon_export_path: setting(settings, "sysmon_export_path", SYSMON_EXPORT_PATH),
        }
    }
}

#[async_trait]
impl GuestAdapter for WindowsGuest {
    fn adapter_name(&self) -> &'static str {
        "windows"
    }

    fn image_marker_path(&self) -> &str {
        &self.marker_path
    }

    fn sample_guest_path(&self) -> &str {
        &self.sample_path
    }

    async fn verify_sample(
        &self,
        session: &mut dyn GuestSession,
        sample_sha: &SampleSha256,
    ) -> Result<(), HypervisorError> {
        let result = session
            .exec(
                r"C:\Windows\System32\certutil.exe",
                &[
                    "-hashfile".to_string(),
                    self.sample_path.clone(),
                    "SHA256".to_string(),
                ],
                TRANSFER_TIMEOUT,
            )
            .await?;
        ensure_success(&result, "certutil checksum verification")?;
        let output = String::from_utf8_lossy(&result.stdout);
        let actual = extract_sha256(&output).ok_or_else(|| {
            HypervisorError::Guest("cannot parse SHA-256 from certutil output".into())
        })?;
        if actual != sample_sha.as_str() {
            return Err(HypervisorError::Guest(format!(
                "sample checksum mismatch: expected {}, got {actual}",
                sample_sha.as_str()
            )));
        }
        Ok(())
    }

    async fn launch_sample(
        &self,
        session: &mut dyn GuestSession,
        max_duration: Duration,
    ) -> Result<SampleLaunch, HypervisorError> {
        let job = launcher_job(&self.sample_path, max_duration);
        let job_bytes = serde_json::to_vec(&job)
            .map_err(|error| HypervisorError::Guest(format!("cannot encode job JSON: {error}")))?;

        let cleanup_script = format!(
            "del /q \"{}\" \"{}\" \"{}\" \"{}\" 2>nul & exit /b 0",
            self.job_path, self.started_path, self.resume_path, self.result_path
        );
        let cleanup = session
            .exec(
                r"C:\Windows\System32\cmd.exe",
                &["/c".to_string(), cleanup_script],
                EXEC_TIMEOUT,
            )
            .await?;
        ensure_success(&cleanup, "cleaning previous launcher files")?;

        session.write_bytes(&self.job_path, &job_bytes).await?;
        let launch = session
            .exec(
                r"C:\Windows\System32\schtasks.exe",
                &[
                    "/run".to_string(),
                    "/tn".to_string(),
                    self.task_name.clone(),
                ],
                EXEC_TIMEOUT,
            )
            .await?;
        ensure_success(&launch, "triggering the launcher scheduled task")?;

        let started: LauncherStarted =
            wait_for_guest_json(session, &self.started_path, LAUNCH_TIMEOUT).await?;
        Ok(SampleLaunch {
            guest_pid: started.pid,
            started_at: OffsetDateTime::now_utc(),
        })
    }

    async fn resume_sample(&self, session: &mut dyn GuestSession) -> Result<(), HypervisorError> {
        session.write_bytes(&self.resume_path, b"resume\n").await
    }

    async fn wait_sample(
        &self,
        session: &mut dyn GuestSession,
        timeout: Duration,
    ) -> Result<ExecutionReceipt, HypervisorError> {
        let result: LauncherResult =
            wait_for_guest_json(session, &self.result_path, timeout).await?;
        Ok(ExecutionReceipt {
            finished_at: OffsetDateTime::now_utc(),
            exit_code: result.exit_code,
            timed_out: result.timed_out,
        })
    }

    async fn collect(
        &self,
        session: &mut dyn GuestSession,
        run_dir: &Path,
    ) -> Result<Vec<CollectedArtifact>, HypervisorError> {
        let export = session
            .exec(
                r"C:\Windows\System32\wevtutil.exe",
                &[
                    "epl".to_string(),
                    "Microsoft-Windows-Sysmon/Operational".to_string(),
                    self.sysmon_export_path.clone(),
                    "/ow:true".to_string(),
                ],
                Duration::from_secs(60),
            )
            .await?;
        ensure_success(&export, "wevtutil Sysmon export")?;

        let artifacts_dir = run_dir.join("artifacts");
        tokio::fs::create_dir_all(&artifacts_dir)
            .await
            .map_err(|error| {
                HypervisorError::Io(format!("cannot create artifacts dir: {error}"))
            })?;
        let host_path = artifacts_dir.join("sysmon.evtx");
        session
            .download_file(&self.sysmon_export_path, &host_path)
            .await?;
        Ok(vec![CollectedArtifact {
            kind: "sysmon_evtx".into(),
            path: host_path,
            content_type: Some("application/octet-stream".into()),
            truncated: false,
        }])
    }
}

fn ensure_success(result: &GuestExecResult, operation: &str) -> Result<(), HypervisorError> {
    if result.timed_out {
        return Err(HypervisorError::Timeout(format!("{operation} timed out")));
    }
    if result.exit_code != Some(0) {
        return Err(HypervisorError::Guest(format!(
            "{operation} failed (exit {:?}): {}",
            result.exit_code,
            String::from_utf8_lossy(&result.stderr)
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_runtime_contract() {
        let adapter = WindowsGuest::from_settings(&BTreeMap::new());
        assert_eq!(adapter.adapter_name(), "windows");
        assert_eq!(
            adapter.sample_guest_path(),
            r"C:\Users\Public\Downloads\argus-sample.bin"
        );
        assert_eq!(
            adapter.image_marker_path(),
            r"C:\ProgramData\ARGUS\image-id.txt"
        );
        assert!(adapter.extra_qemu_args().is_empty());
    }

    #[test]
    fn settings_override_paths() {
        let settings = BTreeMap::from([
            ("launcher_task_name".to_string(), "CustomTask".to_string()),
            (
                "guest_sample_path".to_string(),
                r"C:\Temp\sample.bin".to_string(),
            ),
        ]);
        let adapter = WindowsGuest::from_settings(&settings);
        assert_eq!(adapter.task_name, "CustomTask");
        assert_eq!(adapter.sample_guest_path(), r"C:\Temp\sample.bin");
    }
}
