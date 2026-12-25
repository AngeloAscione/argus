# Operations

This document describes the intended production topology and operational rules.
M7 deployment units and container recipes live in `deploy/systemd/` and
`deploy/docker/`; `deploy/compose.prod.yaml` provides a baseline. The worker
requires `/dev/kvm` and QEMU; API/worker expose internal metrics only.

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

## Authentication and API

- `auth.mode=dev`: one `ARGUS_API_KEY`, allowed only when `api_bind_addr` is
  loopback; intended for local development.
- `auth.mode=api_key`: keys are stored as SHA-256 hashes in `api_keys` with
  scopes `submit`, `read`, `admin`, optional expiry and revocation. Create a
  key once with `argusctl admin key create --name ... --scopes submit,read`.
- Requests are rate-limited per key (`auth.rate_limit_per_minute`), carry
  `X-Request-Id`, and submit/cancel/download/admin actions are written to
  `audit_log`.
- Admin image registration: `GET/POST /api/v1/admin/images` (scope `admin`) or
  `argusctl admin image add/list`.
- Raw sample download is disabled by default (`allow_sample_download=false`).
- OIDC/OAuth2 PKCE remains a deployment integration with a real provider; the
  API scope/audit model is ready for it (ADR-0009).

## Web UI

- Build: `scripts/build-web.sh` (Leptos 0.8 CSR → `web/dist/pkg` using
  `wasm32-unknown-unknown` and matching `wasm-bindgen-cli`).
- Serve: `ARGUS_WEB_DIR` (default `web/dist`); `argus-api` serves `/ui/` with
  CSP, `nosniff`, `no-referrer`, `X-Frame-Options: DENY`. The UI calls
  same-origin `/api/v1` and stores the API key only in browser `localStorage`.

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

- Defaults: 30 days for large derived artifacts (PCAP/NDJSON/trace), 90 days for
  terminal analyses/reports/STIX; configurable via `retention.*` or flags.
- Separate cleanup job: `argusctl retention cleanup [--dry-run]` and
  `argus-retention.timer`; it protects `report`/`stix` during artifact pruning
  and deletes CAS blobs only when no sample/artifact row references the hash.
- It never deletes active analyses; dry-run reports candidates and freed bytes.
- Raw sample download is disabled by default (`ARGUS_ALLOW_SAMPLE_DOWNLOAD=false`).

## Observability

- API metrics listener: `metrics_bind_addr` (default `127.0.0.1:9090`); worker
  metrics listener: `worker_metrics_bind_addr` (default `127.0.0.1:9091`).
  Prometheus text includes queue depth, requests/errors/rate limits/submissions,
  active VMs, phase timings, truncations, Frida drops, lease reconciliation and
  orphan cleanup counters.
- CLI: `argusctl doctor` checks config, data dir, PostgreSQL, blob store, QEMU,
  `/dev/kvm` and the configured golden image.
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

## Deployment and SBOM

- systemd: install binaries under `/usr/local/bin`, config under `/etc/argus`,
  web assets under `/usr/share/argus/web`, data under `/var/lib/argus`.
  `argus-worker` needs `SupplementaryGroups=kvm` and `/dev/kvm`; API can use
  `MemoryDenyWriteExecute=true`.
- Containers/Compose: `deploy/compose.prod.yaml` avvia PostgreSQL, API/UI e
  worker con immagini self-contained (`deploy/docker/argus-api.Dockerfile`,
  `deploy/docker/argus-worker.Dockerfile`; la UI WASM viene compilata nella
  stage `web-builder`). Usare `scripts/compose.sh` così da caricare sempre
  `deploy/.env`:
  ```bash
  cp deploy/.env.example deploy/.env
  # impostare POSTGRES_PASSWORD, KVM_GID=$(stat -c '%g' /dev/kvm),
  # ARGUS_LINUX_IMAGE=/percorso/argus-linux-golden.qcow2
  ./scripts/compose.sh up -d --build
  ./scripts/compose.sh exec -T api argusctl admin key-create \
    --name admin --scopes submit,read,admin
  ```
  Il worker richiede `/dev/kvm` (GID passato con `group_add`) e la golden
  image montata in `/var/lib/argus/images/linux-debian-minimal.qcow2`; i dati
  API/worker condividono il volume `argus_data`. UI su
  `http://127.0.0.1:8080/ui/`; `./scripts/compose.sh ps/logs` per diagnostica
  e `down` per fermare mantenendo i volumi. `down -v` cancella DB e dati.
- SBOM: `scripts/sbom.sh` uses `cargo-cyclonedx` and writes one
  `target/sbom/<crate>.cdx.json` per workspace crate; CI uploads the directory.

## Backup and recovery

- PostgreSQL: regular logical/physical backups plus WAL archiving for production.
- Object store: snapshot/backup consistent with database metadata; verify artifact
  hashes on restore.
- Golden Image: rebuildable from pinned pipeline + manifest; keep at least one
  verified copy offline.
- Restore drill must confirm that report artifact hashes still match.

## Troubleshooting checklist

1. Check `/readyz` and `argusctl doctor`.
2. Inspect analysis status/error code and phase timestamps.
3. Verify QEMU process, overlay, per-run network, and tcpdump have been cleaned up.
4. Check PostgreSQL lease expiry and worker heartbeats.
5. Confirm guest image hash and Sysmon/Frida/launcher readiness markers.
6. For missing telemetry, check truncation flags and collector exit status.
