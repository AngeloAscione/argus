# Changelog

All notable changes to ARGUS are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-25

### Added (M7)

- Authentication modes `dev` (loopback-only static key) and `api_key` (hashed
  keys in `api_keys` with scopes `submit`/`read`/`admin`, expiry/revocation);
  per-key rate limiting; `X-Request-Id`; audit log for submit/cancel/download/
  admin actions; admin image registry API.
- Static web UI built with Leptos 0.8 CSR in `web/` (Leptos/WASM target),
  served by `argus-api` at `/ui/` with CSP/security headers, API key entry in
  localStorage, submissions, analysis list, polling status, findings/IOCs/
  process tree, network, timeline and report/STIX downloads.
- `argusctl` commands: `submit`, `status`, `report`, `cancel`, `export-stix`,
  `doctor`, `admin key create/list/revoke`, `admin image add/list`, and
  `retention cleanup --dry-run`.
- Internal Prometheus listeners: API (`/metrics` on 127.0.0.1:9090) and worker
  (127.0.0.1:9091) with queue depth, requests/errors/rate-limits/submissions,
  active VMs, phase timings, truncations, Frida drops, lease/orphan counters.
- Retention cleanup service with terminal-analysis guard, artifact-kind
  protection for report/STIX, unreferenced CAS blob deletion and dry-run mode;
  defaults 30 days artifacts / 90 days analyses.
- Deployment: systemd units (`argus-api`, `argus-worker`, `argus-retention`),
  container recipes, production Compose, `scripts/build-web.sh`,
  `scripts/sbom.sh`, config examples (`web_dir`, `auth`, `metrics`,
  `worker_metrics_bind_addr`, `retention`, sample download guard by default).
- Tests: API auth/scope/rate-limit/request-id/audit/admin/sample-download/UI
  static serving/CSP, retention service and PostgreSQL M7 repository roundtrip,
  web WASM check/build; docs/threat model/ADR-0003 updated, ADR-0009 added.
- Version bumped to `0.2.0` (release candidate).

### Added

- `argus-domain`: `Analysis`, `SampleRecord`, `ArtifactRecord`, `StoreError`, and
  async repository/blob ports.
- `argus-config`: database URL, API bind address, worker lease/heartbeat/poll
  settings, timeouts, and `ARGUS_*` environment overrides.
- `argus-store`: PostgreSQL migrations, `PostgresStore` repository/queue with
  `FOR UPDATE SKIP LOCKED` claims, lease heartbeat, cancellation, reconciliation,
  artifact persistence, and `LocalBlobStore` content-addressed storage.
- `argus-api`: Axum server with streaming multipart upload, SHA-256/CAS storage,
  Bearer API key middleware, RFC 9457 errors, cursor pagination, OpenAPI 3.1 spec
  at `/api/v1/openapi.json`, health/readiness, and submit/status/list/cancel
  endpoints.
- `argus-orchestrator` and `argus-worker`: job-handler contract and worker core
  with claim loop, heartbeat, cancellation, failure finalization, and lease
  reconciliation.
- `argus-testkit`: `MemoryRepository`, `MemoryBlobStore`, and `FakeJobHandler`.
- Integration tests for API, worker, local blob store, and PostgreSQL repository.
- Docker Compose PostgreSQL service pinned by digest, with healthcheck, init
  script, `.env.example`, and a matching CI service container.
- `Hypervisor` port and `VmHandle`/`GuestIdentity`/`SampleLaunch`/`ExecutionReceipt`/
  `CollectedArtifact` types plus typed `HypervisorError` in `argus-domain`.
- `QemuHypervisor` backend: per-run qcow2 overlay via `qemu-img` (no shell/sudo),
  QMP Unix-socket client, QGA virtio-serial client with chunked file transfer,
  sample checksum verification, launcher job/resume/result handshake, Sysmon EVTX
  collection, isolated QEMU user-mode network (`restrict=on`, loopback `hostfwd`
  only for Frida), `filter-dump` capture, idempotent cleanup, and stale-run
  reconciliation.
- `QemuConfig` settings and `ARGUS_QEMU_*`/`ARGUS_GOLDEN_IMAGE`/`ARGUS_VM_*`
  overrides in `argus-config`.
- `FakeHypervisor` test double in `argus-testkit`.
- Tests for QEMU argument isolation, QMP/QGA protocol behavior, overlay creation,
  real dummy-VM boot/cleanup on KVM, QGA timeouts, and orphan reconciliation.
- M3 Golden Image pipeline under `guest/windows/`: Packer QEMU builder and
  variables, Windows 10/11 Autounattend, guest-side PowerShell provisioning
  (QGA, Sysmon, Frida, launcher, profile hardening, synthetic bait, cleanup,
  readiness, marker), Sysmon 15.x config, Frida 17.x trace script/API list,
  standalone Rust `argus-launcher` (portable core tests + Windows FFI),
  version lock template, host-side bash prepare/build/manifest/smoke scripts,
  and image manifest/marker schemas.
- Golden Image documentation and M2/M3 runtime contract (launcher job/started/
  resume/result files, image marker, Sysmon export, isolated QEMU networking).

### Changed

- Integration tests use `ARGUS_TEST_DATABASE_URL` by default; a development-only
  `ARGUS_TEST_EMBEDDED=1` fallback starts an ephemeral PostgreSQL.
- Refactored `argus-hypervisor` around an extensible `GuestAdapter` /
  `GuestSession` boundary (ADR-0008). The QEMU/QMP/QGA/network/cleanup core is
  now OS-agnostic; Linux and Windows adapters live in
  `argus-hypervisor::guest`; external adapters can be injected with
  `QemuHypervisor::with_adapters`.
- `QemuConfig` now defines named `profiles` (`adapter`, `golden_image`,
  `memory_mb`, `vcpus`, `extra_qemu_args`, `settings`); `ArgusConfig` adds
  `default_profile` (Linux Debian by default) and `ARGUS_DEFAULT_PROFILE`.
  `ARGUS_GOLDEN_IMAGE`, `ARGUS_VM_MEMORY_MB`, `ARGUS_VM_VCPUS` apply to the
  default profile.
- `VmHandle` carries the selected profile. The API accepts an optional multipart
  `profile` field and rejects unknown profiles; default profile comes from
  config.
- Hypervisor core collects `traffic.pcap` generically in addition to
  adapter-specific artifacts; Linux collects `audit.log`.
- Added Linux `GuestAdapter` (sha256sum verification, chmod, runuser + launcher
  handshake, audit log export) and a real-image E2E test gated by
  `ARGUS_TEST_LINUX_IMAGE`.

### Added (M3 Linux)

- `guest/linux/` Debian 12 bookworm genericcloud Golden Image pipeline:
  cloud-init NoCloud seed + guest-side bash provisioning, QGA, Frida 17.32.3
  systemd unit as `argus`, auditd baseline, sysctl ptrace setting, static Rust
  `argus-launcher` crate with tests, version lock, host-side bash
  prepare/build/manifest/smoke scripts, and image manifest/marker schemas.
- Linux Golden Image verified end-to-end on a KVM host: read-only Debian 12
  qcow2 built with the NoCloud seed attached as a read-only virtio disk,
  provisioning (QGA, auditd baseline, Frida, network pinning, cloud-init
  marker), clone smoke test with `restrict=on` and loopback Frida `hostfwd`,
  and `linux_e2e` (sample transfer, launch/resume, PCAP + audit log collection,
  cleanup).
- `docs/adr/0008-guest-adapters.md`, updated architecture and guest-image
  documentation for Linux primary / Windows secondary profiles.

### Added (M4)

- `argus-worker`: real `SandboxJobHandler` with provision/boot/ready/transfer/
  launch/resume/wait/collect/analyze/report phases, cancel checks between phases,
  guaranteed VM cleanup, image identity persistence, bounded sample staging, and
  artifact/report persistence. Added executable `argus-worker` with config,
  startup orphan/lease reconciliation, periodic lease reaper, and graceful
  `SIGINT`/`SIGTERM` shutdown.
- `argus-collectors`: bounded Linux auditd log parser with quoted-field support,
  malformed-line skipping, and explicit byte/record truncation flags.
- `argus-analysis`: normalized `BehaviorEvent` and `ProcessNode` models plus
  Linux auditd event normalization and `execve` process-tree reconstruction with
  bounded input.
- `argus-report`: `Report.process_tree`, `build_report` from analysis output,
  process-count validation, and artifact manifest generation.
- `argus-domain`/`argus-store`: `AnalysisRepository::set_image_id`, PostgreSQL
  implementation, and test coverage.
- `argus-api`: authenticated report and artifact endpoints
  (`/analyses/{id}/report`, `/artifacts`, `/artifacts/{kind}`) with artifact
  content types and OpenAPI schemas.
- Worker tests for full fake-backed lifecycle, phase-failure cleanup, early
  cancellation; API report/artifact tests; optional full-stack Linux E2E test
  (`ARGUS_TEST_LINUX_IMAGE`) covering upload via API, QEMU worker execution,
  process tree, PCAP/audit log retrieval, report validation, and run cleanup.

### Added (M5)

- `network_mode=simulated`: API validates `isolated` (default) / `simulated`
  (rejects `nat`); QEMU adds only per-run loopback `guestfwd` rules to Rust
  HTTP/TLS responders (`argus-hypervisor::simulator`), never NAT/shared bridge.
- Capture controls: configurable `qemu.capture_snaplen` (default 256) and
  `qemu.capture_max_bytes` (default 64 MiB); a monitor stops QEMU `filter-dump`
  at the cap via QMP and marks the `pcap` artifact `truncated`.
- `argus-collectors::pcap`: bounded PCAP parser for IPv4 flows, DNS
  query/response, HTTP method/URI/Host/User-Agent, and TLS ClientHello SNI
  (Ethernet/raw-IP/cooked link types, malformed/truncated flags).
- `argus-analysis`: network events normalized from PCAP, `network` artifact
  summary, Frida summary `api_call_count`/truncation propagation.
- `argus-frida` crate (isolated `unsafe` FFI exception) using `frida-sys` with
  auto-download devkit; attaches to the suspended sample PID, loads the
  versioned Linux trace script generated from `guest/linux/frida/api-list.json`,
  streams batches into `FridaTraceWriter`, and posts a bounded dispose/flush.
- `argus-collectors::frida`: bounded host trace writer with per-API/global/byte
  caps, argument truncation, malformed message and callback-drop counters, and
  collector/session traits.
- `argus-worker`: Frida attach happens after launcher `started.json` and before
  `resume.flag`; `frida_trace` (NDJSON) and `frida_summary` (JSON) artifacts are
  persisted with the run; attach failure fails the analysis before resume.
- Linux Golden Image: `argus-pause.so` LD_PRELOAD constructor performs a
  one-shot socketpair handshake before `main` (ready byte -> block in
  interruptible read -> resume byte), keeping the sample in state `S` and
  avoiding libc startup symbol interposition; launcher allocates the
  socketpair on a high descriptor, exposes `LD_PRELOAD`/`ARGUS_PAUSE_FD`, and
  keeps a ptrace fallback for host unit tests. Frida can attach while the
  sample sleeps before main; E2E samples use high I/O descriptors so they do
  not close Frida's control descriptors.
- Tests: PCAP parser fixtures, Frida trace writer bounds, config validation,
  API network mode, QEMU simulated args/capture cap monitor; full-stack Linux
  E2E now generates DNS/HTTP/TLS traffic without Internet, verifies parsed
  network records, Frida trace/summary artifacts, API retrieval, and cleanup.

### Added (M6)

- `argus-analysis`: synthetic Linux ProcessGuid correlation across auditd exec
  events and child syscalls; `frida_trace` NDJSON normalization into bounded
  API behavior events; bounded IOC extraction (sample hash, network domains,
  IPv4, URLs, file paths, URLs/IPs from arguments) with type/value
  deduplication and source/confidence merge.
- Versioned ruleset `crates/argus-analysis/rules/linux-default.toml` with pure
  deterministic matching, evidence caps, ATT&CK technique validation, and
  findings (`rule_id`, version, severity, confidence, evidence). Rules cover
  HTTP/DNS/TLS, Frida API calls, and execution from `/home` or `/tmp`.
- `argus-report`: findings populated from rule output and validated; typed STIX
  2.1 model and deterministic ID builder (identity, malware, file SCO,
  indicators for IOCs at >=70 confidence, observed network SCOs with
  `communicates-with`, ATT&CK attack-patterns with `uses`, `indicates`
  relationships); vendored OASIS STIX 2.1 JSON schemas with offline
  `jsonschema` golden validation test; STIX timestamps formatted with milliseconds as required by the official schema.
- `argus-api`: cursor-paginated `GET /analyses/{id}/events` and
  `/api-calls`, `GET /analyses/{id}/network`, `GET /analyses/{id}/stix`, and
  OpenAPI schemas; worker persists `stix` artifact (`application/stix+json;version=2.1`)
  and includes it in the report artifact manifest.
- M5 closeout: refreshed README worker/collector status and documented the
  Frida low-fd interference caveat in `guest/linux/README.md`.
- Tests: analysis correlation/IOC/rule/Frida-trace tests, STIX typed/dedup and
  official schema validation, API pagination/artifact tests, worker artifact
  manifest/STIX validation, Linux E2E findings/IOC/STIX/events assertions.

## [0.1.0] - 2026-12-24

### Added

- Initial Rust workspace bootstrap (`argus_rust`) with twelve crates.
- Pinned Rust toolchain (`rust-toolchain.toml`), workspace lints, `rustfmt`, and
  `cargo-deny` policy.
- `argus-domain` core identifiers, SHA-256 digest validation, and analysis state
  machine with unit tests.
- `argus-config` typed TOML configuration with validation and example file.
- `argus-report` versioned report schema with validation and JSON round-trip
  tests.
- `argusctl` CLI with version output.
- Dual license `MIT OR Apache-2.0` with `LICENSE-MIT` and `LICENSE-APACHE`.
- Documentation set: README, architecture, threat model, guest image, operations,
  versioning, and initial ADRs.
- GitHub Actions CI workflow and Dependabot configuration.

### Changed

- Legacy Python prototype moved to `../legacy/` as read-only historical
  reference; it is no longer part of the new repository.
- Replaced `chrono` with `time` after `cargo-deny` flagged the advisory
  `RUSTSEC-2026-0543` (unmaintained crate).
