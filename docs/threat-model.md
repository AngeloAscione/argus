# Threat Model

## Scope

This document covers the ARGUS host, workers, API, storage, network, and guest
Windows image. It does not cover the security of third-party software beyond how
ARGUS configures and isolates it (QEMU, Sysmon, Frida, Windows).

## Assets

1. **Host hypervisor and worker host** — kernel, QEMU processes, host filesystem,
   credentials, other analyses.
2. **Analysis evidence** — samples, EVTX, PCAP, API traces, reports, STIX bundles.
3. **API credentials and operator sessions** — API keys, OIDC tokens, admin scope.
4. **Golden image and image build inputs** — Windows ISO, drivers, provisioning
   scripts, image hash.
5. **Network** — host management network, guest network, artifact storage.

## Adversaries

- **Malicious sample:** arbitrary code in the guest; may attempt VM detection,
  monitoring tampering, host escape, network scan, or data exfiltration.
- **Malicious API client:** sends malformed/large uploads, path traversal strings,
  abusive requests, or tries to access other analyses.
- **Malformed data:** corrupted EVTX, PCAP, Frida messages, guest output.
- **Compromised dependency:** crate, container image, or external tool.
- **Operator error:** running a sample on the wrong host, enabling NAT, misconfiguring
  retention or permissions.

## Trust boundaries

| Boundary | Examples | Primary controls |
|---|---|---|
| Guest ↔ host | QEMU/KVM, virtio, QGA, Frida, launcher | KVM isolation, read-only backing, unprivileged QEMU, no host shares, per-run network, bounded guest channels |
| Client ↔ API | Upload, filename, query params, auth | Size limits, streaming upload, authn/authz, rate limits, response schema, escaping/CSP |
| Worker ↔ DB/storage | SQL, blob paths | Parameterized queries, transactions, content-addressed paths, least-privilege DB user |
| Host ↔ Internet | Package downloads, sample egress | Default deny guest egress, pinned deps, `cargo-deny`, no sample upload to third parties |

## Threats and mitigations

| Threat | Mitigation | Verification |
|---|---|---|
| Malware detects VM and stays dormant | Best-effort image hardening, realistic profile, hidden KVM signature where legal/appropriate; documented as non-guaranteed | Lab baseline, image review; do not claim undetectability |
| Malware reaches Internet or host services | Per-run isolated network, default drop, management channel separation, no NAT | Negative network test: VM cannot reach Internet/host services |
| Malware disables monitoring | Sysmon as protected service, least-privilege Frida, monitor heartbeat and gap detection | Test: sample kills monitor; report flags telemetry gap |
| Malware escapes guest | KVM + up-to-date QEMU, no shared folders/clipboard, unprivileged QEMU, cgroup/seccomp/AppArmor, minimal device model | Host hardening checklist; guest escape tests are out of scope but dependencies tracked |
| Malware floods artifacts/disk | Per-run quotas, PCAP snaplen/rotation/size cap, Frida caps, bounded report, parser limits | Tests for truncation and disk-full paths |
| Upload path traversal or overwrite | Server-generated IDs/filenames, content-addressed storage, reject invalid input | Unit/integration tests including `../` and duplicate names |
| Unauthorized analysis access | API keys hashed in DB, OIDC PKCE, scopes, rate limits, admin on separate listener/scope | Auth bypass and IDOR tests |
| XSS in report/UI | Framework escaping, no untrusted `innerHTML`, strict CSP | Browser test with malicious sample filename/domain |
| Malformed EVTX/PCAP/Frida data crashes worker | Typed parsers, per-record error counters, size limits, no unbounded allocation | Fixture fuzz-like malformed tests |
| Worker crash leaves orphan VM/tcpdump/overlay | Lease/reaper, startup reconciler, RAII guards, idempotent cleanup | Kill-worker integration test; assert no orphan resources |
| Sample is executed as SYSTEM | Launcher/agent uses standard user token; QGA not used for sample execution | Guest test: whoami/token integrity is non-admin |
| Legacy NAT or shared bridge is reused | Explicit ban in AGENTS, config validation rejects `nat` for untrusted profile | Config/unit test; E2E network test |
| Malware/data leaked to external services | No external submission; no telemetry by default; redact samples in logs | Code review; audit log test |

## Security invariants

The normative list is in [`../AGENTS.md`](../AGENTS.md) §5. Critical invariants:

- Every sample executes only in a disposable KVM/QEMU VM with a read-only backing
  image and overlay.
- Guest egress is default-deny; `nat` is forbidden for untrusted samples.
- The sample runs as an unprivileged guest user; no SYSTEM execution.
- No `sudo`, shell interpolation, or payload in process argv in services.
- No path derived from client input; no arbitrary file serving.
- All non-health API endpoints require authentication in production.
- Cleanup is idempotent and verified on success, error, cancellation, and crash.
- Artifacts are immutable, hashed, and carry provenance.

## Out of scope / residual risks

- A determined adversary may still evade VM detection; anti-evasion is iterative.
- A QEMU/KVM or Windows 0-day escape is possible; host dependencies must be
  patched and the lab network isolated from production.
- Fake network simulation is detectable and does not reproduce real Internet.
- Behavioral findings are heuristic; every finding carries confidence and evidence
  and must not be treated as a legal attribution.

## Review triggers

Update this document whenever a change touches hypervisor, network, guest agent,
sample execution, upload/API auth, artifact storage, or cleanup. Security-sensitive
changes require tests for each negative case named in this document.

## M7 product review notes

- API keys are high-entropy random tokens stored only as SHA-256 hashes; raw keys
  are shown once by `argusctl admin key create`. Keys support expiry/revocation
  and least-privilege scopes (`submit`/`read`/`admin`). `dev` mode is restricted
  to loopback binding.
- Per-key rate limiting, request IDs and audit logging reduce abuse and improve
  traceability; logs never include sample bytes/payloads/API keys.
- Raw sample download is disabled by default; artifact endpoints validate kind and
  never accept filesystem paths.
- The web UI is Rust/WASM served with strict CSP (`frame-ancestors 'none'`,
  `object-src 'none'`, `wasm-unsafe-eval` only) and never uses `innerHTML`.
- Retention cleanup protects reports/STIX while pruning large artifacts, deletes
  blobs only when unreferenced, and supports `--dry-run`.
- Metrics listeners bind to loopback internal addresses; production reverse proxy
  must not expose `/metrics`.
- Container deployment still requires a trusted host and `/dev/kvm`; the worker
  image must be run only on the dedicated KVM host. OIDC/PKCE provider
  integration remains a documented follow-up (ADR-0009).
