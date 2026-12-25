use argus_config::{DEFAULT_PROFILE_LINUX, GuestProfileConfig, QemuConfig};
use argus_domain::{Analysis, AnalysisId, AnalysisStatus, Hypervisor, SampleSha256};
use argus_hypervisor::QemuHypervisor;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;
use time::OffsetDateTime;

fn qemu_available() -> bool {
    PathBuf::from("/usr/bin/qemu-system-x86_64").exists()
        && PathBuf::from("/usr/bin/qemu-img").exists()
        && PathBuf::from("/dev/kvm").exists()
}

fn config_for_image(image: PathBuf) -> QemuConfig {
    QemuConfig {
        binary: PathBuf::from("/usr/bin/qemu-system-x86_64"),
        img_binary: PathBuf::from("/usr/bin/qemu-img"),
        qmp_timeout_seconds: 15,
        ready_poll_interval_ms: 200,
        profiles: BTreeMap::from([(
            DEFAULT_PROFILE_LINUX.to_string(),
            GuestProfileConfig {
                adapter: "linux".into(),
                golden_image: image,
                memory_mb: 2048,
                vcpus: 2,
                extra_qemu_args: Vec::new(),
                settings: BTreeMap::new(),
            },
        )]),
        ..QemuConfig::default()
    }
}

fn analysis() -> Analysis {
    let now = OffsetDateTime::now_utc();
    Analysis {
        id: AnalysisId::generate(),
        sample_sha256: SampleSha256::parse(&"0".repeat(64)).expect("valid digest"),
        status: AnalysisStatus::Queued,
        profile: DEFAULT_PROFILE_LINUX.into(),
        image_id: None,
        network_mode: "isolated".into(),
        attempts: 0,
        worker_id: None,
        lease_expires_at: None,
        cancel_requested_at: None,
        created_at: now,
        started_at: None,
        finished_at: None,
        error_code: None,
        error_message: None,
    }
}

async fn run_e2e(
    hypervisor: &QemuHypervisor,
    handle: &argus_domain::VmHandle,
    sample_path: &std::path::Path,
    sample_sha: &SampleSha256,
) -> Result<(), String> {
    let identity = hypervisor
        .wait_ready(handle, Duration::from_secs(180))
        .await
        .map_err(|error| format!("wait_ready failed: {error}"))?;
    if identity.image_marker.trim().is_empty() {
        return Err("empty guest image marker".into());
    }

    hypervisor
        .transfer_sample(handle, sample_sha, sample_path)
        .await
        .map_err(|error| format!("transfer_sample failed: {error}"))?;

    let launch = hypervisor
        .launch_sample(handle, Duration::from_secs(10))
        .await
        .map_err(|error| format!("launch_sample failed: {error}"))?;
    if launch.guest_pid.is_none() {
        return Err("launcher did not report a guest pid".into());
    }

    hypervisor
        .resume_sample(handle)
        .await
        .map_err(|error| format!("resume_sample failed: {error}"))?;

    let receipt = hypervisor
        .wait_sample(handle, Duration::from_secs(20))
        .await
        .map_err(|error| format!("wait_sample failed: {error}"))?;
    if receipt.timed_out {
        return Err("sample timed out".into());
    }
    if receipt.exit_code != Some(0) {
        return Err(format!("unexpected exit code: {:?}", receipt.exit_code));
    }

    let artifacts = hypervisor
        .collect(handle)
        .await
        .map_err(|error| format!("collect failed: {error}"))?;
    if !artifacts.iter().any(|artifact| artifact.kind == "pcap") {
        return Err("pcap artifact missing".into());
    }
    if !artifacts
        .iter()
        .any(|artifact| artifact.kind == "audit_log")
    {
        return Err("audit_log artifact missing".into());
    }
    Ok(())
}

#[tokio::test]
async fn linux_golden_image_boot_transfer_execute_collect_cleanup() {
    let Some(image) = std::env::var_os("ARGUS_TEST_LINUX_IMAGE").map(PathBuf::from) else {
        eprintln!("skipping Linux E2E: set ARGUS_TEST_LINUX_IMAGE to a golden qcow2");
        return;
    };
    if !image.is_file() || !qemu_available() {
        eprintln!("skipping Linux E2E: image or qemu/kvm unavailable");
        return;
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let sample_path = dir.path().join("sample.sh");
    let sample_bytes = b"#!/bin/sh\nexit 0\n";
    std::fs::write(&sample_path, sample_bytes).expect("write sample");
    let sample_sha = SampleSha256::parse(&hex::encode(Sha256::digest(sample_bytes)))
        .expect("valid sample digest");

    let data_dir = dir.path().join("data");
    let hypervisor = QemuHypervisor::new(config_for_image(image), &data_dir);
    let analysis = analysis();
    let handle = hypervisor
        .provision(&analysis)
        .await
        .expect("provision Linux VM");
    assert_eq!(handle.profile, DEFAULT_PROFILE_LINUX);

    let boot = hypervisor.boot(&handle, Duration::from_secs(30)).await;
    let outcome = match boot {
        Ok(()) => run_e2e(&hypervisor, &handle, &sample_path, &sample_sha).await,
        Err(error) => Err(format!("boot failed: {error}")),
    };
    let cleanup = hypervisor.cleanup(&handle).await;

    if let Err(error) = cleanup {
        panic!("cleanup failed after Linux E2E: {error}");
    }
    assert!(!handle.run_dir.exists(), "run dir must be removed");
    if let Err(error) = outcome {
        panic!("Linux E2E failed: {error}");
    }
}
