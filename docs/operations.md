# Operations

This document describes the intended production topology and operational rules.
Exact systemd units and deployment manifests are added as the corresponding
milestones are implemented.

## Local development database

PostgreSQL for development and integration tests is defined in the root
`compose.yaml`:

```bash
cp .env.example .env
docker compose up -d postgres
set -a; . ./.env; set +a
cargo test --workspace --all-targets
```

- Image is pinned by version and digest; the service binds only to `127.0.0.1`.
- A named volume holds data; `docker compose down -v` destroys it.
- The init script creates the `argus` and `argus_test` databases on first start.
- CI uses an equivalent pinned PostgreSQL service and exports
  `ARGUS_TEST_DATABASE_URL`.
- `ARGUS_TEST_EMBEDDED=1` is a development-only fallback for machines without
  Docker; it starts an ephemeral PostgreSQL for the store integration test.

## Topology

- **API host(s):** stateless `argus-api` behind a TLS reverse proxy; serves web UI
  and REST API; connects to PostgreSQL and object storage.
- **Worker host(s):** Linux host with KVM, QEMU, isolated per-run networking, and
  the Golden Image; runs `argus-worker` with a bounded number of concurrent VMs.
- **PostgreSQL:** source of truth for samples metadata, analyses, leases, artifacts,
  and audit log. Use a dedicated least-privilege role and encrypted connections.
- **Object store:** local content-addressed filesystem for the first release;
  S3-compatible adapter later. Stores samples, EVTX, PCAP, NDJSON, reports, STIX.
- **Network:** management/API network separate from analysis egress. Guest networks
  are per-run and default-deny; no NAT for untrusted samples.

## Configuration

- Base defaults in `config/default.toml` (non-secret) plus environment overrides.
- Secrets (`ARGUS_DATABASE_URL` password, API/OIDC secrets) only through environment
  or secret files with restrictive permissions; never in Git or report snapshots.
- Startup validates configuration and fails fast on missing/invalid values.
- Each analysis records the redacted configuration hash and tool/image versions.

## Storage layout (local)

```
/var/lib/argus/
├── objects/sha256/<aa>/<bb>/<hash>   # content-addressed blobs
├── runs/<analysis-id>/               # ephemeral per-run workspace
└── tmp/                              # upload staging, same filesystem for atomic rename
```

- Write to temporary file, fsync, then atomic rename into CAS.
- Permissions: service user only; sample blobs `0600`; no directory listing over API.
- Run directories are ephemeral and must be removed by cleanup/reconciler.
- Keep upload staging on the same filesystem as CAS to guarantee atomic rename.

## Retention

- Configurable per artifact kind (samples, PCAP, EVTX, NDJSON, reports, STIX).
- Defaults should be conservative and documented before public deployment.
- A separate cleanup job enforces retention and reports freed space; it must never
  delete artifacts referenced by non-expired analyses or an active audit hold.
- Raw sample download is disabled by default (`ARGUS_ALLOW_SAMPLE_DOWNLOAD=false`).

## Observability

- Structured JSON logs with `analysis_id`, `worker_id`, `phase`, `attempt`.
- Metrics: queue depth, phase duration, active VMs, collection truncation, failures
  by code, expired leases, orphan cleanup, disk usage, Frida dropped messages.
- Health endpoints: `/healthz` (process alive) and `/readyz` (DB/storage/hypervisor
  readiness); `/metrics` bound to an internal listener.
- Never log sample bytes, raw secrets, or full network payloads.

## Worker lifecycle

- Run `argus-worker` against the configured PostgreSQL/blob store with KVM/QEMU and
  a readable Golden Image; set `ARGUS_WORKER_ID` to a stable host identity (defaults
  to the process id). `SIGINT`/`SIGTERM` stop the claim loop gracefully.
- `argus-worker` claims a job, extends its lease with heartbeats, runs phases with
  per-phase and overall deadlines, and releases/updates the lease at completion.
- On startup, reconcile leftover QEMU processes, overlays, capture processes,
  network resources, and run directories, then reconcile expired leases; a
  periodic reaper repeats lease reconciliation while the worker runs. Mark
  non-recoverable analyses as failed with an explicit error code.
- If cleanup fails, keep an alert/metric and retry; never hide orphan resources.
- `network_mode=simulated` can be selected on upload to expose only the per-run
  loopback HTTP/TLS simulator via `guestfwd`; `isolated` remains the default.
- Frida config (`[frida]`) enables spawn-before-resume tracing; artifacts are
  `frida_trace`, `frida_summary`, `network`, `pcap`, `audit_log`, `events`,
  `process_tree`, and `report`.

## Backup and recovery

- PostgreSQL: regular logical/physical backups plus WAL archiving for production.
- Object store: snapshot/backup consistent with database metadata; verify artifact
  hashes on restore.
- Golden Image: rebuildable from pinned pipeline + manifest; keep at least one
  verified copy offline.
- Restore drill must confirm that report artifact hashes still match.

## Troubleshooting checklist

1. Check `/readyz` and `argusctl doctor` (when implemented).
2. Inspect analysis status/error code and phase timestamps.
3. Verify QEMU process, overlay, per-run network, and tcpdump have been cleaned up.
4. Check PostgreSQL lease expiry and worker heartbeats.
5. Confirm guest image hash and Sysmon/Frida/launcher readiness markers.
6. For missing telemetry, check truncation flags and collector exit status.
