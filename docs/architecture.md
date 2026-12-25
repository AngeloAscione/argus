# Architecture

## Goals

ARGUS is a self-hosted dynamic malware analysis sandbox. The host control plane
and workers are written in Rust. The guest is a disposable Windows VM managed by
QEMU/KVM. Every analysis must be isolated, observable, reproducible, and safe to
clean up after failure or cancellation.

The project rules and invariants are in [`../AGENTS.md`](../AGENTS.md).

## Principles

1. **Control plane and data plane are separate.** `argus-api` validates, stores,
   and enqueues; `argus-worker` owns QEMU, guest I/O, collectors, and cleanup.
2. **PostgreSQL is the source of truth.** Analysis state, leases, and audit data
   live in the database; no critical state lives only in process memory.
3. **One isolated run per analysis.** A unique analysis ID identifies an overlay,
   working directory, network namespace/bridge, and artifact set.
4. **Untrusted by default.** Uploads, filenames, EVTX, PCAP, Frida messages, and
   guest output are parsed with limits and typed validation.
5. **Fail cleanly.** Every phase has a timeout; cancellation, worker crash, and
   startup reconciliation must not leave orphaned QEMU/capture/network resources.
6. **Bounded output.** Full event streams live in NDJSON/PCAP/EVTX artifacts; the
   top-level JSON report stays bounded and paginated through the API.

## Logical view

```mermaid
flowchart LR
  U[Client / Web UI] -->|upload sample| API[argus-api]
  API -->|atomic CAS write| CAS[(Object store)]
  API -->|INSERT analysis QUEUED| DB[(PostgreSQL)]
  API -->|read state/report| DB
  API -->|stream artifacts| CAS
  W[argus-worker] -->|claim with lease| DB
  W --> H[argus-hypervisor]
  H --> Q[QEMU/KVM + qcow2 overlay]
  Q --> G[Guest golden image read-only: Linux / Windows]
  W --> C[argus-collectors]
  C --> A[argus-analysis]
  A --> R[argus-report]
  R --> CAS
  R --> DB
```

## Crate map

| Crate | Responsibility |
|---|---|
| `argus-domain` | Pure IDs, lifecycle state machine, normalized events, findings, domain errors |
| `argus-config` | Typed TOML configuration, validation, redaction, profile settings |
| `argus-hypervisor` | `Hypervisor` port, OS-agnostic QEMU/KVM core (overlay, QMP, QGA, network, cleanup), and `GuestAdapter` implementations for Linux and Windows |
| `argus-collectors` | Sysmon EVTX, Frida client/guest script, PCAP capture/parsing |
| `argus-analysis` | Normalization, process tree via ProcessGuid, correlation, rules, IOC, ATT&CK |
| `argus-report` | Versioned report schema, manifest, NDJSON artifact refs, STIX 2.1 |
| `argus-store` | PostgreSQL repositories/migrations, DB-backed queue, content-addressed object store |
| `argus-orchestrator` | Workflow, state transitions, leases, timeouts, cancellation, reconciliation |
| `argus-api` | Versioned HTTP API, OpenAPI, auth, pagination, SSE, health/metrics |
| `argus-worker` | Worker runtime: claim job, run workflow, heartbeat, cleanup |
| `argus-cli` | `argusctl` operator CLI |
| `argus-testkit` | Fake hypervisor/collector, deterministic builders, sanitized fixtures |

Dependency direction: `argus-domain` has no infrastructure dependencies; concrete
adapters (QEMU, PostgreSQL, Frida, EVTX, PCAP) implement ports and are wired only
in binaries. `argus-api` must not import hypervisor or collector crates.

## Analysis lifecycle

```
queued -> provisioning -> booting -> transferring -> running -> collecting -> analyzing -> reporting -> completed
   |           |            |            |            |            |           |           |
   +-----------+------------+------------+------------+------------+-----------+-----------+-> failed
queued / active -> cancelling -> cancelled
```

Each transition is validated in `argus-domain` and persisted with timestamps.
`attempts`, `worker_id`, `lease_expires_at`, and `cancel_requested_at` are stored
on the analysis row. A reaper requeues expired leases only before execution;
a sample that may already have run is never silently retried.

## Run flow

1. **Submit:** stream upload to a temporary file with a size cap, compute SHA-256,
   atomically move into the content-addressed store, insert `samples` and
   `analyses` (`queued`) in one transaction, return `202` + `Location`.
2. **Claim:** worker updates a queued row using `FOR UPDATE SKIP LOCKED`, records
   `worker_id` and lease, and enters `provisioning`.
3. **Provision:** create run directory, qcow2 overlay with read-only backing file,
   per-run isolated network, start unprivileged QEMU with cgroup limits.
4. **Boot:** poll QGA/guest readiness with backoff and deadline; verify Sysmon,
   Frida, clock sync, and image identity marker. No fixed `sleep`.
5. **Transfer:** write sample to the guest via bounded chunks, verify SHA-256
   guest-side, use a server-generated safe filename.
6. **Execute:** launch the sample as a non-privileged guest user, suspended;
   attach Frida; resume; record exact UTC start and PID. Stop after root exit plus
   grace period or maximum duration.
7. **Collect:** stop capture with exit verification; export Sysmon EVTX; collect
   Frida trace; record truncation flags.
8. **Analyze:** normalize events, correlate Sysmon/Frida/network by ProcessGuid and
   time, extract IOCs, apply versioned rules, map ATT&CK.
9. **Report:** write bounded `report.json`, NDJSON streams, `stix.json`, manifest
   with SHA-256, and provenance.
10. **Cleanup:** idempotent guard stops capture, QEMU, network, overlay, sockets,
    and temporary files. Partial artifacts are marked incomplete on failure.

## Hypervisor and guest boundary

- **Default backend:** direct QEMU/KVM via QMP and `qemu-img`; no `libvirtd`.
  `QemuHypervisor` creates per-run qcow2 overlays, launches QEMU with
  `-machine q35,accel=kvm -cpu host`, speaks QMP over a Unix socket, and cleans
  up by QMP `quit`, child wait/kill, and run-directory removal.
- **Guest adapters:** OS-specific behavior lives behind
  `argus_hypervisor::guest::GuestAdapter` (selected by `analysis.profile` from
  `qemu.profiles`): marker and sample paths, checksum command, suspended
  launch/resume/result handshake, and artifact export. The core never hardcodes
  Windows or Linux paths/commands. New operating systems are added by
  implementing `GuestAdapter` and registering a module/profile; external
  adapters can be injected with `QemuHypervisor::with_adapters`. See
  [`adr/0008-guest-adapters.md`](adr/0008-guest-adapters.md).
- **Network:** QEMU user-mode networking uses `restrict=on`
  (`-netdev user,id=argusnet,restrict=on,...`), which blocks guest→host and
  guest→Internet traffic. Explicit forwarding rules are limited to
  `hostfwd=tcp:127.0.0.1:<ephemeral>-:27042` for the guest Frida server and,
  when `network_mode=simulated`, per-run `guestfwd` rules to loopback-only Rust
  HTTP/TLS responders (`10.0.2.100:80/443`). Traffic is captured by QEMU
  `filter-dump` with configurable snaplen and byte cap into `traffic.pcap`;
  the cap stops capture via QMP and marks the artifact truncated.
- **Guest I/O:** QEMU Guest Agent over virtio-serial for service operations,
  exposed to adapters through the minimal `GuestSession` interface. The sample
  is never executed directly by QGA.
  - **Linux (default profile `linux-debian-minimal`):** QGA writes
    `/var/lib/argus/run/job.json` and spawns
    `/usr/sbin/runuser -u argus -- /opt/argus/argus-launcher`; the launcher runs
    as the non-privileged `argus` user, starts the sample suspended, writes
    `started.json`, waits for `resume.flag`, resumes, enforces the timeout, and
    writes `result.json`. The adapter also collects
    `/var/log/audit/audit.log` and the hypervisor core adds `traffic.pcap`.
  - **Windows (profile `windows-10-default`):** QGA writes
    `C:\ProgramData\ARGUS\run\job.json` and triggers the `ArgusLauncher`
    scheduled task running as the standard `argus` user; the same
    job/started/resume/result handshake applies, and Sysmon EVTX is collected.
- **Frida:** same non-privileged guest user as the sample; host reaches port
  27042 only through the per-run loopback forwarding rule. `argus-frida`
  attaches while the sample is paused before `main` (Linux `argus-pause.so`
  LD_PRELOAD constructor socketpair handshake), loads the versioned trace
  script, waits for its ready event, then worker writes `resume.flag`. The
  launcher forwards the resume byte and the sample continues its real `main`. Detailed batches are bounded by per-API/global/byte limits and
  persisted as `frida_trace` NDJSON plus `frida_summary` JSON.
- **Network analysis:** `argus-collectors::pcap` parses bounded PCAP into
  flows, DNS query/response, HTTP Host/URI/User-Agent, and TLS SNI; normalized
  network events enter `events.ndjson` and the parsed summary is `network.json`.
- **Golden image:** immutable backing file, integrity checked before use, manifest
  recorded in every report; the adapter image marker (`/var/lib/argus/image-id.txt`
  on Linux, `C:\ProgramData\ARGUS\image-id.txt` on Windows) is checked during
  readiness.

## Network modes

| Mode | Behavior |
|---|---|
| `isolated` | Default. No route to Internet; DNS sinkhole; only host→guest management |
| `simulated` | Per-run fake DNS/HTTP/HTTPS and full local capture; no real Internet |
| `nat` | Forbidden for untrusted samples; never reuse legacy `win10-net.xml` |

Capture uses a per-run interface/namespace, expires by time and size, uses a
snaplen cap, and is always terminated by a cleanup guard.

## Data contracts

- **Report:** `argus-report` schema `1.0`, bounded summary + IOC + findings +
  process tree + artifact refs + provenance. Full events, Frida trace, and
  network summary are separate artifacts (`events`, `frida_trace`,
  `frida_summary`, `network`, `pcap`, `audit_log`, `report`).
- **Artifacts:** immutable after finalization; SHA-256 + size + content type;
  content-addressed storage; no filesystem path exposed through the API.
- **Provenance:** image ID/hash, config hash (redacted), tool versions, timestamps,
  network mode, truncation flags, worker version.
- **Configuration:** TOML + environment overrides, validated at startup; secrets
  excluded from config files and redacted in snapshots.

## Open decisions

See [`adr/`](adr/) for proposed decisions on direct QEMU, DB queue, frontend
toolchain, network modes, guest agent, bounded report, and STIX modeling.

### M6 — Analisi, regole e STIX

- `argus-analysis` assegna ProcessGuid sintetici Linux (`linux:<pid>:<exec-ts>`)
  e correla figli/eventi; normalizza anche `frida_trace` in eventi `source=frida`.
- IOC bounded con deduplica per `(kind,value)` e merge di fonti/confidenza.
- Regole pure in TOML versionato (`crates/argus-analysis/rules/linux-default.toml`);
  ogni finding espone `rule_id`, versione, severità, confidenza, tecniche ATT&CK
  ed evidenze puntuali.
- `argus-report` genera un bundle STIX 2.1 tipizzato con ID deterministici,
  indicatori solo sopra soglia di confidenza, SCO di rete separati e
  relazioni `indicates`/`communicates-with`/`uses`; gli schemi OASIS sono
  vendored e il bundle viene validato offline contro lo schema ufficiale nei
  test.
- API: `/events` e `/api-calls` paginati a cursore, `/network` e `/stix`.
