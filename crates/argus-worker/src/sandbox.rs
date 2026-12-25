//! Real QEMU-backed job handler for ARGUS M4.
//!
//! The handler owns the analysis-specific phases (provision, boot, transfer,
//! execute, collect, analyze, report). The worker core owns claiming, leases,
//! heartbeats, reconciliation, and terminal error persistence.

use crate::metrics;
use argus_analysis::{AnalysisOutput, ArtifactInput, analyze_artifacts};
use argus_collectors::audit::DEFAULT_MAX_AUDIT_BYTES;
use argus_collectors::frida::{FridaAttachRequest, FridaCollector};
use argus_collectors::pcap::DEFAULT_MAX_PCAP_BYTES;
use argus_config::ArgusConfig;
use argus_domain::{
    Analysis, AnalysisStatus, ArtifactRecord, BlobStore, CollectedArtifact, Hypervisor,
    HypervisorError, SampleSha256, VmHandle,
};
use argus_orchestrator::{JobContext, JobHandler, JobOutcome, OrchestratorError};
use argus_report::{
    Artifact, ReportInput, STIX_SPEC_VERSION, build_report, build_stix_bundle, validate_stix_bundle,
};
use async_trait::async_trait;
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::io::AsyncReadExt;
use tokio::time::{MissedTickBehavior, interval};
use tracing::{error, info, warn};

const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(250);
const SAMPLE_WAIT_GRACE: Duration = Duration::from_secs(30);

/// Runtime settings for the sandbox handler.
#[derive(Debug, Clone)]
pub struct SandboxSettings {
    /// Maximum sample execution duration.
    pub analysis_duration: Duration,
    /// Guest boot/readiness timeout.
    pub boot_timeout: Duration,
    /// Artifact collection timeout.
    pub collect_timeout: Duration,
    /// Directory used for short-lived sample and generated artifact files.
    pub work_dir: PathBuf,
    /// SHA-256 of the redacted effective configuration.
    pub config_hash: String,
    /// SHA-256 of the golden image, if known.
    pub image_sha256: Option<String>,
    /// Component versions recorded in report provenance.
    pub versions: BTreeMap<String, String>,
}

impl SandboxSettings {
    /// Builds handler settings from validated application configuration.
    pub fn from_config(config: &ArgusConfig) -> Result<Self, serde_json::Error> {
        let safe_config = json!({
            "data_dir": &config.data_dir,
            "max_sample_bytes": config.max_sample_bytes,
            "analysis_duration_seconds": config.analysis_duration_seconds,
            "max_concurrent_vms": config.max_concurrent_vms,
            "worker_lease_seconds": config.worker_lease_seconds,
            "worker_heartbeat_seconds": config.worker_heartbeat_seconds,
            "worker_poll_interval_ms": config.worker_poll_interval_ms,
            "boot_timeout_seconds": config.boot_timeout_seconds,
            "collect_timeout_seconds": config.collect_timeout_seconds,
            "default_profile": &config.default_profile,
            "frida": &config.frida,
            "qemu": &config.qemu,
        });
        let bytes = serde_json::to_vec(&safe_config)?;
        let config_hash = hex::encode(Sha256::digest(&bytes));
        let versions = BTreeMap::from([
            ("argus".into(), env!("CARGO_PKG_VERSION").into()),
            ("argus-worker".into(), env!("CARGO_PKG_VERSION").into()),
            ("argus-rules".into(), argus_analysis::RULESET_VERSION.into()),
            ("stix".into(), STIX_SPEC_VERSION.into()),
        ]);
        Ok(Self {
            analysis_duration: Duration::from_secs(config.analysis_duration_seconds),
            boot_timeout: Duration::from_secs(config.boot_timeout_seconds),
            collect_timeout: Duration::from_secs(config.collect_timeout_seconds),
            work_dir: config.data_dir.join("tmp").join("samples"),
            config_hash,
            image_sha256: None,
            versions,
        })
    }
}

/// Job handler backed by a `Hypervisor`, a content-addressed blob store, and
/// the bounded analysis/report pipeline.
#[derive(Clone)]
pub struct SandboxJobHandler {
    hypervisor: Arc<dyn Hypervisor>,
    blobs: Arc<dyn BlobStore>,
    settings: SandboxSettings,
    frida: Option<Arc<dyn FridaCollector>>,
}

impl SandboxJobHandler {
    /// Creates a sandbox handler with explicit dependencies.
    pub fn new(
        hypervisor: Arc<dyn Hypervisor>,
        blobs: Arc<dyn BlobStore>,
        settings: SandboxSettings,
    ) -> Self {
        Self {
            hypervisor,
            blobs,
            settings,
            frida: None,
        }
    }

    /// Enables spawn-before-resume Frida tracing when a collector is supplied.
    pub fn with_frida(mut self, frida: Option<Arc<dyn FridaCollector>>) -> Self {
        self.frida = frida;
        self
    }

    async fn execute_phases(
        &self,
        ctx: &JobContext,
        vm_slot: &mut Option<VmHandle>,
    ) -> Result<JobOutcome, OrchestratorError> {
        let mut phase = AnalysisStatus::Provisioning;
        let mut analysis = self.load(ctx).await?;

        if let Some(outcome) = self.check_cancel(ctx, phase).await? {
            return Ok(outcome);
        }

        let vm = self
            .call_hypervisor(
                ctx,
                phase,
                "provision",
                self.hypervisor.provision(&analysis),
            )
            .await?;
        *vm_slot = Some(vm.clone());
        metrics::vm_started();

        if let Some(outcome) = self.check_cancel(ctx, phase).await? {
            return Ok(outcome);
        }
        self.transition(ctx, &mut phase, AnalysisStatus::Booting)
            .await?;

        self.call_hypervisor(
            ctx,
            phase,
            "boot",
            self.hypervisor.boot(&vm, self.settings.boot_timeout),
        )
        .await?;

        let identity = match self
            .wait_cancelable(
                ctx,
                self.hypervisor.wait_ready(&vm, self.settings.boot_timeout),
            )
            .await?
        {
            WaitResult::Done(result) => self.hypervisor_result(ctx, phase, "wait_ready", result)?,
            WaitResult::Cancelled => return self.cancel_phase(ctx, phase).await,
        };
        if !ctx
            .repository
            .set_image_id(ctx.analysis.id, &identity.image_marker)
            .await?
        {
            return Err(OrchestratorError::Handler(
                "image identity update failed".into(),
            ));
        }
        analysis.image_id = Some(identity.image_marker);

        if let Some(outcome) = self.check_cancel(ctx, phase).await? {
            return Ok(outcome);
        }
        self.transition(ctx, &mut phase, AnalysisStatus::Transferring)
            .await?;

        let sample = self.materialize_sample(&analysis.sample_sha256).await?;
        let transfer_result = self
            .wait_cancelable(
                ctx,
                self.hypervisor
                    .transfer_sample(&vm, &analysis.sample_sha256, sample.path()),
            )
            .await;
        drop(sample);
        match transfer_result? {
            WaitResult::Done(result) => self.hypervisor_result(ctx, phase, "transfer", result)?,
            WaitResult::Cancelled => return self.cancel_phase(ctx, phase).await,
        }

        if let Some(outcome) = self.check_cancel(ctx, phase).await? {
            return Ok(outcome);
        }
        self.transition(ctx, &mut phase, AnalysisStatus::Running)
            .await?;

        let launch = self
            .call_hypervisor(
                ctx,
                phase,
                "launch",
                self.hypervisor
                    .launch_sample(&vm, self.settings.analysis_duration),
            )
            .await?;
        info!(
            analysis_id = %ctx.analysis.id,
            guest_pid = ?launch.guest_pid,
            "sample launched suspended"
        );

        let mut frida_session = None;
        if let Some(collector) = &self.frida {
            let guest_pid = launch.guest_pid.ok_or_else(|| {
                OrchestratorError::Handler(
                    "running: launcher did not report a guest PID for Frida".into(),
                )
            })?;
            let trace_path = vm.run_dir.join("frida-trace.ndjson");
            let address = format!("127.0.0.1:{}", vm.host_frida_port);
            let attach_deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            let session = loop {
                let request = FridaAttachRequest {
                    address: address.clone(),
                    pid: guest_pid,
                    trace_path: trace_path.clone(),
                };
                match collector.attach(request).await {
                    Ok(session) => break session,
                    Err(error) if tokio::time::Instant::now() < attach_deadline => {
                        warn!(
                            analysis_id = %ctx.analysis.id,
                            error = %error,
                            "frida not ready yet; retrying attach"
                        );
                        if let Some(outcome) = self.check_cancel(ctx, phase).await? {
                            return Ok(outcome);
                        }
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    Err(error) => {
                        error!(
                            analysis_id = %ctx.analysis.id,
                            error = %error,
                            "frida attach failed before resume"
                        );
                        return Err(OrchestratorError::Handler(
                            "running: frida attach failed".into(),
                        ));
                    }
                }
            };
            info!(
                analysis_id = %ctx.analysis.id,
                guest_pid,
                "frida attached before sample resume"
            );
            frida_session = Some((session, trace_path));
            // Give the agent a short settle window after the script reports
            // ready before allowing the sample to leave the pre-main pause.
            tokio::time::sleep(Duration::from_millis(500)).await;
        }

        if let Some(outcome) = self.check_cancel(ctx, phase).await? {
            return Ok(outcome);
        }
        info!(analysis_id = %ctx.analysis.id, "resuming sample after instrumentation");
        self.call_hypervisor(ctx, phase, "resume", self.hypervisor.resume_sample(&vm))
            .await?;

        let wait_timeout = self
            .settings
            .analysis_duration
            .saturating_add(SAMPLE_WAIT_GRACE);
        let receipt = match self
            .wait_cancelable(ctx, self.hypervisor.wait_sample(&vm, wait_timeout))
            .await?
        {
            WaitResult::Done(result) => {
                self.hypervisor_result(ctx, phase, "wait_sample", result)?
            }
            WaitResult::Cancelled => return self.cancel_phase(ctx, phase).await,
        };
        info!(
            analysis_id = %ctx.analysis.id,
            exit_code = ?receipt.exit_code,
            timed_out = receipt.timed_out,
            "sample execution finished"
        );

        let frida_output = if let Some((session, trace_path)) = frida_session.take() {
            let summary = session.finalize().await.map_err(|error| {
                error!(
                    analysis_id = %ctx.analysis.id,
                    error = %error,
                    "frida finalize failed"
                );
                OrchestratorError::Handler("running: frida finalize failed".into())
            })?;
            let summary_path = vm.run_dir.join("frida-summary.json");
            let dropped = summary
                .dropped_records
                .saturating_add(summary.host_dropped_records);
            if dropped > 0 {
                metrics::frida_drops(dropped);
            }
            let summary_bytes = serde_json::to_vec(&summary).map_err(|error| {
                error!(error = %error, "cannot serialize frida summary");
                OrchestratorError::Handler("running: cannot encode frida summary".into())
            })?;
            tokio::fs::write(&summary_path, summary_bytes)
                .await
                .map_err(|error| {
                    error!(error = %error, "cannot write frida summary");
                    OrchestratorError::Handler("running: cannot write frida summary".into())
                })?;
            Some((summary, trace_path, summary_path))
        } else {
            None
        };

        if let Some(outcome) = self.check_cancel(ctx, phase).await? {
            return Ok(outcome);
        }
        self.transition(ctx, &mut phase, AnalysisStatus::Collecting)
            .await?;

        let collect = async {
            match tokio::time::timeout(self.settings.collect_timeout, self.hypervisor.collect(&vm))
                .await
            {
                Ok(result) => result,
                Err(_) => Err(HypervisorError::Timeout("collect timed out".into())),
            }
        };
        let mut collected = match self.wait_cancelable(ctx, collect).await? {
            WaitResult::Done(result) => self.hypervisor_result(ctx, phase, "collect", result)?,
            WaitResult::Cancelled => return self.cancel_phase(ctx, phase).await,
        };
        if let Some((summary, trace_path, summary_path)) = frida_output {
            collected.push(CollectedArtifact {
                kind: "frida_trace".into(),
                path: trace_path,
                content_type: Some("application/x-ndjson".into()),
                truncated: summary.truncated,
            });
            collected.push(CollectedArtifact {
                kind: "frida_summary".into(),
                path: summary_path,
                content_type: Some("application/json".into()),
                truncated: summary.truncated,
            });
        }

        self.transition(ctx, &mut phase, AnalysisStatus::Analyzing)
            .await?;
        // Read/analyze collected files and persist raw artifacts while the
        // per-run directory still exists; cleanup then removes the VM and run
        // directory before report generation.
        let output = self.analyze_collected(ctx, &collected).await?;
        let now = OffsetDateTime::now_utc();
        let mut report_artifacts = self.persist_collected(ctx, &collected, now).await?;

        if let Err(error) = self.hypervisor.cleanup(&vm).await {
            error!(
                analysis_id = %ctx.analysis.id,
                error = %error,
                "vm cleanup failed after collection"
            );
            return Err(OrchestratorError::Handler(format!(
                "cleanup: {}",
                hypervisor_error_label(&error)
            )));
        }
        *vm_slot = None;
        metrics::vm_stopped();

        self.transition(ctx, &mut phase, AnalysisStatus::Reporting)
            .await?;
        self.persist_report(ctx, &analysis, &output, &mut report_artifacts, now)
            .await?;

        Ok(JobOutcome::Completed)
    }

    async fn execute_cleanup(
        &self,
        ctx: &JobContext,
        vm_slot: &mut Option<VmHandle>,
    ) -> Option<&'static str> {
        let vm = vm_slot.take()?;
        metrics::vm_stopped();
        match self.hypervisor.cleanup(&vm).await {
            Ok(()) => None,
            Err(error) => {
                error!(
                    analysis_id = %ctx.analysis.id,
                    error = %error,
                    "vm cleanup failed"
                );
                Some(hypervisor_error_label(&error))
            }
        }
    }

    async fn load(&self, ctx: &JobContext) -> Result<Analysis, OrchestratorError> {
        ctx.repository
            .get_analysis(ctx.analysis.id)
            .await?
            .ok_or_else(|| OrchestratorError::Handler("analysis disappeared".into()))
    }

    async fn transition(
        &self,
        ctx: &JobContext,
        phase: &mut AnalysisStatus,
        next: AnalysisStatus,
    ) -> Result<(), OrchestratorError> {
        let current = *phase;
        ctx.transition_phase(current, next, OffsetDateTime::now_utc())
            .await?;
        *phase = next;
        Ok(())
    }

    async fn check_cancel(
        &self,
        ctx: &JobContext,
        phase: AnalysisStatus,
    ) -> Result<Option<JobOutcome>, OrchestratorError> {
        let latest = self.load(ctx).await?;
        if !latest.cancel_requested() {
            return Ok(None);
        }
        if phase == AnalysisStatus::Cancelling {
            return Ok(Some(JobOutcome::Cancelled));
        }
        if !phase.can_transition_to(AnalysisStatus::Cancelling) {
            return Err(OrchestratorError::Handler(format!(
                "cannot cancel from {}",
                phase.as_str()
            )));
        }
        ctx.transition_phase(phase, AnalysisStatus::Cancelling, OffsetDateTime::now_utc())
            .await?;
        Ok(Some(JobOutcome::Cancelled))
    }

    async fn cancel_phase(
        &self,
        ctx: &JobContext,
        phase: AnalysisStatus,
    ) -> Result<JobOutcome, OrchestratorError> {
        match self.check_cancel(ctx, phase).await? {
            Some(outcome) => Ok(outcome),
            None => Err(OrchestratorError::Handler(
                "cancellation signal could not be persisted".into(),
            )),
        }
    }

    async fn call_hypervisor<T, F>(
        &self,
        ctx: &JobContext,
        phase: AnalysisStatus,
        operation: &'static str,
        future: F,
    ) -> Result<T, OrchestratorError>
    where
        F: Future<Output = Result<T, HypervisorError>>,
    {
        let started = std::time::Instant::now();
        let result = future.await;
        metrics::observe_phase(operation, started.elapsed().as_secs_f64());
        self.hypervisor_result(ctx, phase, operation, result)
    }

    fn hypervisor_result<T>(
        &self,
        ctx: &JobContext,
        phase: AnalysisStatus,
        operation: &'static str,
        result: Result<T, HypervisorError>,
    ) -> Result<T, OrchestratorError> {
        result.map_err(|error| {
            error!(
                analysis_id = %ctx.analysis.id,
                phase = phase.as_str(),
                operation,
                error = %error,
                "sandbox phase failed"
            );
            OrchestratorError::Handler(format!(
                "{}: {} ({})",
                phase.as_str(),
                hypervisor_error_label(&error),
                operation
            ))
        })
    }

    async fn wait_cancelable<T, F>(
        &self,
        ctx: &JobContext,
        future: F,
    ) -> Result<WaitResult<T>, OrchestratorError>
    where
        F: Future<Output = T>,
    {
        let mut future = std::pin::pin!(future);
        let mut ticker = interval(CANCEL_POLL_INTERVAL);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                result = &mut future => return Ok(WaitResult::Done(result)),
                _ = ticker.tick() => {
                    let latest = self.load(ctx).await?;
                    if latest.cancel_requested() {
                        return Ok(WaitResult::Cancelled);
                    }
                }
            }
        }
    }

    async fn materialize_sample(
        &self,
        sha256: &SampleSha256,
    ) -> Result<tempfile::NamedTempFile, OrchestratorError> {
        let bytes = self.blobs.read_bytes(sha256).await?;
        tokio::fs::create_dir_all(&self.settings.work_dir)
            .await
            .map_err(|error| {
                error!(error = %error, "cannot create sample work directory");
                OrchestratorError::Handler("sample work directory unavailable".into())
            })?;
        let file = tempfile::Builder::new()
            .prefix("argus-sample-")
            .tempfile_in(&self.settings.work_dir)
            .map_err(|error| {
                error!(error = %error, "cannot create temporary sample file");
                OrchestratorError::Handler("cannot create temporary sample file".into())
            })?;
        tokio::fs::write(file.path(), &bytes)
            .await
            .map_err(|error| {
                error!(error = %error, "cannot write temporary sample file");
                OrchestratorError::Handler("cannot write temporary sample file".into())
            })?;
        Ok(file)
    }

    async fn analyze_collected(
        &self,
        ctx: &JobContext,
        artifacts: &[CollectedArtifact],
    ) -> Result<AnalysisOutput, OrchestratorError> {
        const MAX_FRIDA_SUMMARY_BYTES: usize = 1024 * 1024;
        const MAX_FRIDA_TRACE_BYTES: usize = 16 * 1024 * 1024;
        let mut buffers: Vec<(String, Vec<u8>)> = Vec::new();
        for artifact in artifacts {
            let limit = match artifact.kind.as_str() {
                "audit_log" => Some(DEFAULT_MAX_AUDIT_BYTES),
                "pcap" => Some(DEFAULT_MAX_PCAP_BYTES),
                "frida_summary" => Some(MAX_FRIDA_SUMMARY_BYTES),
                "frida_trace" => Some(MAX_FRIDA_TRACE_BYTES),
                _ => None,
            };
            let Some(limit) = limit else {
                continue;
            };
            let bytes = read_bounded(&artifact.path, limit.saturating_add(1))
                .await
                .map_err(|error| {
                    error!(
                        analysis_id = %ctx.analysis.id,
                        kind = %artifact.kind,
                        error = %error,
                        "cannot read collected artifact for analysis"
                    );
                    OrchestratorError::Handler(format!(
                        "cannot read collected artifact {}",
                        artifact.kind
                    ))
                })?;
            buffers.push((artifact.kind.clone(), bytes));
        }
        let inputs = buffers
            .iter()
            .map(|(kind, bytes)| ArtifactInput {
                kind: kind.as_str(),
                bytes: bytes.as_slice(),
            })
            .collect::<Vec<_>>();
        Ok(analyze_artifacts(&ctx.analysis.sample_sha256, &inputs))
    }

    async fn persist_collected(
        &self,
        ctx: &JobContext,
        collected: &[CollectedArtifact],
        now: OffsetDateTime,
    ) -> Result<Vec<Artifact>, OrchestratorError> {
        let mut report_artifacts = Vec::new();
        let mut kinds = BTreeSet::new();
        for artifact in collected {
            if !kinds.insert(artifact.kind.clone()) {
                return Err(OrchestratorError::Handler(format!(
                    "duplicate collected artifact kind {}",
                    artifact.kind
                )));
            }
            let stored = self.blobs.put_file(&artifact.path).await?;
            let record = ArtifactRecord {
                analysis_id: ctx.analysis.id,
                kind: artifact.kind.clone(),
                sha256: stored.sha256.clone(),
                size_bytes: stored.size_bytes,
                content_type: artifact.content_type.clone(),
                truncated: artifact.truncated,
                created_at: now,
            };
            ctx.repository.insert_artifact(&record).await?;
            report_artifacts.push(Artifact {
                kind: artifact.kind.clone(),
                sha256: stored.sha256.as_str().to_string(),
                size_bytes: stored.size_bytes,
                truncated: artifact.truncated,
            });
        }
        Ok(report_artifacts)
    }

    async fn persist_report(
        &self,
        ctx: &JobContext,
        analysis: &Analysis,
        output: &AnalysisOutput,
        report_artifacts: &mut Vec<Artifact>,
        now: OffsetDateTime,
    ) -> Result<(), OrchestratorError> {
        let events = ndjson_bytes(&output.events)?;
        let event_artifact = self
            .store_generated_artifact(
                ctx,
                "events",
                Some("application/x-ndjson"),
                &events,
                output.truncated,
                now,
            )
            .await?;
        report_artifacts.push(event_artifact);

        let process_tree = ndjson_bytes(&output.process_tree)?;
        let process_artifact = self
            .store_generated_artifact(
                ctx,
                "process_tree",
                Some("application/x-ndjson"),
                &process_tree,
                output.truncated,
                now,
            )
            .await?;
        report_artifacts.push(process_artifact);

        if !output.network.is_empty() {
            let network_bytes = serde_json::to_vec_pretty(&output.network).map_err(|error| {
                error!(error = %error, "cannot serialize network summary");
                OrchestratorError::Handler("cannot serialize network artifact".into())
            })?;
            let network_artifact = self
                .store_generated_artifact(
                    ctx,
                    "network",
                    Some("application/json"),
                    &network_bytes,
                    output.network.truncated,
                    now,
                )
                .await?;
            report_artifacts.push(network_artifact);
        }

        let build_input = |artifacts: Vec<Artifact>| ReportInput {
            analysis,
            status: AnalysisStatus::Completed,
            image_id: analysis.image_id.clone(),
            finished_at: Some(now),
            output,
            artifacts,
            config_hash: self.settings.config_hash.clone(),
            image_sha256: self.settings.image_sha256.clone(),
            versions: self.settings.versions.clone(),
        };
        let preliminary = build_report(build_input(report_artifacts.clone()));
        preliminary
            .validate()
            .map_err(|error| OrchestratorError::Handler(format!("report validation: {error}")))?;
        let stix_bundle = build_stix_bundle(&preliminary, now);
        validate_stix_bundle(&stix_bundle)
            .map_err(|error| OrchestratorError::Handler(format!("STIX validation: {error}")))?;
        let stix_bytes = serde_json::to_vec_pretty(&stix_bundle).map_err(|error| {
            error!(error = %error, "cannot serialize STIX bundle");
            OrchestratorError::Handler("cannot serialize STIX bundle".into())
        })?;
        let stix_artifact = self
            .store_generated_artifact(
                ctx,
                "stix",
                Some("application/stix+json;version=2.1"),
                &stix_bytes,
                preliminary.summary.truncated,
                now,
            )
            .await?;
        report_artifacts.push(stix_artifact);

        if output.truncated {
            metrics::truncation();
        }
        let report = build_report(build_input(report_artifacts.clone()));
        report
            .validate()
            .map_err(|error| OrchestratorError::Handler(format!("report validation: {error}")))?;
        let report_bytes = serde_json::to_vec_pretty(&report).map_err(|error| {
            error!(error = %error, "cannot serialize report");
            OrchestratorError::Handler("cannot serialize report".into())
        })?;
        self.store_generated_artifact(
            ctx,
            "report",
            Some("application/json"),
            &report_bytes,
            report.summary.truncated,
            now,
        )
        .await?;

        info!(
            analysis_id = %ctx.analysis.id,
            events = output.events.len(),
            processes = output.process_tree.len(),
            findings = report.findings.len(),
            iocs = report.iocs.len(),
            "analysis artifacts and report persisted"
        );
        Ok(())
    }

    async fn store_generated_artifact(
        &self,
        ctx: &JobContext,
        kind: &str,
        content_type: Option<&str>,
        bytes: &[u8],
        truncated: bool,
        created_at: OffsetDateTime,
    ) -> Result<Artifact, OrchestratorError> {
        tokio::fs::create_dir_all(&self.settings.work_dir)
            .await
            .map_err(|error| {
                error!(error = %error, "cannot create artifact work directory");
                OrchestratorError::Handler("artifact work directory unavailable".into())
            })?;
        let file = tempfile::Builder::new()
            .prefix("argus-artifact-")
            .tempfile_in(&self.settings.work_dir)
            .map_err(|error| {
                error!(error = %error, "cannot create temporary artifact file");
                OrchestratorError::Handler("cannot create temporary artifact file".into())
            })?;
        tokio::fs::write(file.path(), bytes)
            .await
            .map_err(|error| {
                error!(error = %error, "cannot write temporary artifact file");
                OrchestratorError::Handler("cannot write temporary artifact file".into())
            })?;
        let stored = self.blobs.put_file(file.path()).await?;
        let record = ArtifactRecord {
            analysis_id: ctx.analysis.id,
            kind: kind.to_string(),
            sha256: stored.sha256.clone(),
            size_bytes: stored.size_bytes,
            content_type: content_type.map(str::to_string),
            truncated,
            created_at,
        };
        ctx.repository.insert_artifact(&record).await?;
        Ok(Artifact {
            kind: kind.to_string(),
            sha256: stored.sha256.as_str().to_string(),
            size_bytes: stored.size_bytes,
            truncated,
        })
    }
}

#[async_trait]
impl JobHandler for SandboxJobHandler {
    async fn execute(&self, ctx: &JobContext) -> Result<JobOutcome, OrchestratorError> {
        let mut vm_slot = None;
        let result = self.execute_phases(ctx, &mut vm_slot).await;
        if result.is_err() {
            metrics::job_error();
        }
        let cleanup_error = self.execute_cleanup(ctx, &mut vm_slot).await;

        match (result, cleanup_error) {
            (Ok(outcome), None) => Ok(outcome),
            (Ok(_), Some(cleanup)) => {
                Err(OrchestratorError::Handler(format!("cleanup: {cleanup}")))
            }
            (Err(error), None) => Err(error),
            (Err(error), Some(cleanup)) => {
                warn!(
                    analysis_id = %ctx.analysis.id,
                    "phase error and cleanup error both occurred"
                );
                Err(OrchestratorError::Handler(format!(
                    "{error}; cleanup: {cleanup}"
                )))
            }
        }
    }
}

enum WaitResult<T> {
    Done(T),
    Cancelled,
}

fn hypervisor_error_label(error: &HypervisorError) -> &'static str {
    match error {
        HypervisorError::Config(_) => "config",
        HypervisorError::Qemu(_) => "qemu",
        HypervisorError::Qmp(_) => "qmp",
        HypervisorError::GuestAgent(_) => "guest_agent",
        HypervisorError::Timeout(_) => "timeout",
        HypervisorError::Io(_) => "io",
        HypervisorError::Guest(_) => "guest",
        HypervisorError::Cleanup(_) => "cleanup",
    }
}

fn ndjson_bytes<T: Serialize>(items: &[T]) -> Result<Vec<u8>, OrchestratorError> {
    let mut bytes = Vec::new();
    for item in items {
        serde_json::to_writer(&mut bytes, item).map_err(|error| {
            error!(error = %error, "cannot serialize NDJSON item");
            OrchestratorError::Handler("cannot serialize analysis artifact".into())
        })?;
        bytes.push(b'\n');
    }
    Ok(bytes)
}

async fn read_bounded(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    let file = tokio::fs::File::open(path).await?;
    let mut bytes = Vec::new();
    file.take(limit as u64).read_to_end(&mut bytes).await?;
    Ok(bytes)
}
