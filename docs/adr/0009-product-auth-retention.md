# ADR-0009: Product authentication, retention and deployment baseline

- Status: Accepted
- Date: 2026-12-25

## Context

M7 must move ARGUS from a single static development key to a deployable
control plane without weakening the sandbox isolation invariants. There is no
external OIDC provider available in the development environment.

## Decision

- Authentication modes: `dev` (one `ARGUS_API_KEY`, loopback `api_bind_addr`
  only) and `api_key` (high-entropy keys stored as SHA-256 hashes in
  PostgreSQL, scopes `submit`/`read`/`admin`, expiry and revocation). OIDC/PKCE
  is prepared as a deployment/reverse-proxy follow-up until a real provider is
  available to test.
- Every protected request is authenticated and rate-limited per key; responses
  carry `X-Request-Id`; submit/cancel/download/admin actions are audited.
- `/metrics` listeners bind internally (`127.0.0.1:9090` API and
  `127.0.0.1:9091` worker by default) and are never exposed by public routing.
- Retention is a separate CLI/systemd-timer job: terminal analyses/reports/STIX
  default 90 days, PCAP/NDJSON/trace artifacts 30 days; report/STIX are
  protected during artifact pruning and CAS blobs are deleted only when no
  sample/artifact row references their hash.
- Deployment baseline: systemd units for bare-metal API/worker/retention and
  container recipes; worker needs `/dev/kvm` and QEMU. Raw sample download is
  disabled by default.
- Web UI is Leptos/WASM served by `argus-api` (see ADR-0003).

## Consequences

- No plaintext API keys at rest; raw keys are shown only once at creation.
- `argusctl` provides submit/status/report/cancel/STIX, doctor, admin key/image
  and retention cleanup.
- OIDC browser login remains a follow-up integration behind a real provider;
  the API scope model and audit context are already compatible with it.
