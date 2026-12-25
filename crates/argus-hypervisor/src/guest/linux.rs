use super::{
    GuestAdapter, GuestExecResult, GuestSession, LauncherResult, LauncherStarted, extract_sha256,
    launcher_job, setting, wait_for_guest_json,
};
use argus_domain::{
    CollectedArtifact, ExecutionReceipt, HypervisorError, SampleLaunch, SampleSha256,
};
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use time::OffsetDateTime;

const RUN_DIR: &str = "/var/lib/argus/run";
const LAUNCHER_PATH: &str = "/opt/argus/argus-launcher";
const RUNUSER_BINARY: &str = "/usr/sbin/runuser";
const RUN_AS_USER: &str = "argus";
const SHA256SUM_BINARY: &str = "/usr/bin/sha256sum";
const CHMOD_BINARY: &str = "/usr/bin/chmod";
const RM_BINARY: &str = "/bin/rm";
const SAMPLE_PATH: &str = "/home/argus/argus-sample.bin";
const MARKER_PATH: &str = "/var/lib/argus/image-id.txt";
const AUDIT_LOG_PATH: &str = "/var/log/audit/audit.log";
const LAUNCH_TIMEOUT: Duration = Duration::from_secs(30);
const EXEC_TIMEOUT: Duration = Duration::from_secs(15);
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(60);

/// Guest adapter for the Debian minimal Golden Image.
#[derive(Debug, Clone)]
pub struct LinuxGuest {
    run_dir: PathBuf,
    launcher_path: String,
    runuser_binary: String,
    run_as_user: String,
    sha256sum_binary: String,
    chmod_binary: String,
    rm_binary: String,
    sample_path: String,
    marker_path: String,
    audit_log_path: String,
}

impl LinuxGuest {
    /// Creates an adapter from profile-specific settings.
    pub fn from_settings(settings: &BTreeMap<String, String>) -> Self {
        Self {
            run_dir: PathBuf::from(setting(settings, "run_dir", RUN_DIR)),
            launcher_path: setting(settings, "launcher_path", LAUNCHER_PATH),
            runuser_binary: setting(settings, "runuser_binary", RUNUSER_BINARY),
            run_as_user: setting(settings, "run_as_user", RUN_AS_USER),
            sha256sum_binary: setting(settings, "sha256sum_binary", SHA256SUM_BINARY),
            chmod_binary: setting(settings, "chmod_binary", CHMOD_BINARY),
            rm_binary: setting(settings, "rm_binary", RM_BINARY),
            sample_path: setting(settings, "sample_path", SAMPLE_PATH),
            marker_path: setting(settings, "image_marker_path", MARKER_PATH),
            audit_log_path: setting(settings, "audit_log_path", AUDIT_LOG_PATH),
        }
    }

    fn job_path(&self) -> String {
        self.run_dir.join("job.json").display().to_string()
    }

    fn started_path(&self) -> String {
        self.run_dir.join("started.json").display().to_string()
    }

    fn resume_path(&self) -> String {
        self.run_dir.join("resume.flag").display().to_string()
    }

    fn result_path(&self) -> String {
        self.run_dir.join("result.json").display().to_string()
    }
}

#[async_trait]
impl GuestAdapter for LinuxGuest {
    fn adapter_name(&self) -> &'static str {
        "linux"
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
                &self.sha256sum_binary,
                std::slice::from_ref(&self.sample_path),
                TRANSFER_TIMEOUT,
            )
            .await?;
        ensure_success(&result, "sha256sum verification")?;
        let output = String::from_utf8_lossy(&result.stdout);
        let actual = extract_sha256(&output).ok_or_else(|| {
            HypervisorError::Guest("cannot parse SHA-256 from sha256sum output".into())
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

        let cleanup = session
            .exec(
                &self.rm_binary,
                &[
                    "-f".to_string(),
                    self.job_path(),
                    self.started_path(),
                    self.resume_path(),
                    self.result_path(),
                ],
                EXEC_TIMEOUT,
            )
            .await?;
        ensure_success(&cleanup, "cleaning previous launcher files")?;

        session.write_bytes(&self.job_path(), &job_bytes).await?;
        let chmod_result = session
            .exec(
                &self.chmod_binary,
                &["0755".to_string(), self.sample_path.clone()],
                EXEC_TIMEOUT,
            )
            .await?;
        ensure_success(&chmod_result, "making the sample executable")?;
        let args = vec![
            "-u".to_string(),
            self.run_as_user.clone(),
            "--".to_string(),
            self.launcher_path.clone(),
        ];
        session.spawn(&self.runuser_binary, &args).await?;

        let started: LauncherStarted =
            wait_for_guest_json(session, &self.started_path(), LAUNCH_TIMEOUT).await?;
        Ok(SampleLaunch {
            guest_pid: started.pid,
            started_at: OffsetDateTime::now_utc(),
        })
    }

    async fn resume_sample(&self, session: &mut dyn GuestSession) -> Result<(), HypervisorError> {
        session.write_bytes(&self.resume_path(), b"resume\n").await
    }

    async fn wait_sample(
        &self,
        session: &mut dyn GuestSession,
        timeout: Duration,
    ) -> Result<ExecutionReceipt, HypervisorError> {
        let result: LauncherResult =
            wait_for_guest_json(session, &self.result_path(), timeout).await?;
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
        let artifacts_dir = run_dir.join("artifacts");
        tokio::fs::create_dir_all(&artifacts_dir)
            .await
            .map_err(|error| {
                HypervisorError::Io(format!("cannot create artifacts dir: {error}"))
            })?;
        let host_path = artifacts_dir.join("audit.log");
        session
            .download_file(&self.audit_log_path, &host_path)
            .await?;
        Ok(vec![CollectedArtifact {
            kind: "audit_log".into(),
            path: host_path,
            content_type: Some("text/plain".into()),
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
        let adapter = LinuxGuest::from_settings(&BTreeMap::new());
        assert_eq!(adapter.adapter_name(), "linux");
        assert_eq!(adapter.sample_guest_path(), "/home/argus/argus-sample.bin");
        assert_eq!(adapter.image_marker_path(), "/var/lib/argus/image-id.txt");
        assert_eq!(adapter.job_path(), "/var/lib/argus/run/job.json");
        assert_eq!(adapter.started_path(), "/var/lib/argus/run/started.json");
        assert_eq!(adapter.resume_path(), "/var/lib/argus/run/resume.flag");
        assert_eq!(adapter.result_path(), "/var/lib/argus/run/result.json");
        assert!(adapter.extra_qemu_args().is_empty());
    }

    #[test]
    fn settings_override_paths() {
        let settings = BTreeMap::from([
            ("run_dir".to_string(), "/tmp/argus-run".to_string()),
            (
                "sample_path".to_string(),
                "/home/argus/custom.bin".to_string(),
            ),
        ]);
        let adapter = LinuxGuest::from_settings(&settings);
        assert_eq!(adapter.job_path(), "/tmp/argus-run/job.json");
        assert_eq!(adapter.sample_guest_path(), "/home/argus/custom.bin");
    }
}
