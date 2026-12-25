# ADR-0005: Rust guest launcher/agent

- Status: Proposed
- Date: 2026-12-24

## Context

The legacy code used QEMU Guest Agent `guest-exec` to launch the sample. No user
token was supplied, so execution normally inherits the QGA service context (typically
SYSTEM), contrary to the thesis claim of a standard user. The sample also started
before Frida attached, losing early API calls.

## Decision

Introduce a Windows guest component in Rust:

- short term: `argus-launcher` creates the sample process with a non-privileged
  analysis user token, suspended, returns PID/timestamps, and resumes only after
  the host attaches Frida;
- medium term: `argus-guest-agent` replaces QGA on the data plane with a typed,
  bounded, authenticated control channel over virtio-serial.

QGA may remain for service operations such as ping/clock, but must never execute
the sample as SYSTEM.

## Implementation note (M2)

M2 never executes the sample with QGA. The guest contract is:

- `C:\ProgramData\ARGUS\run\job.json`: `{"sample_path": "...", "timeout_seconds": N}`
- `C:\ProgramData\ARGUS\run\started.json`: `{"pid": <u32>}`
- `C:\ProgramData\ARGUS\run\resume.flag`: written by the host after instrumentation
- `C:\ProgramData\ARGUS\run\result.json`: `{"exit_code": <i32|null>, "timed_out": <bool>}`

The host triggers the `ArgusLauncher` scheduled task, which runs as the standard
`argus` user. QGA is limited to file transfer, checksum/export commands, and
starting the scheduled task.

## Consequences

- Correct privilege model and earlier Frida visibility.
- Additional Windows Rust code, service installation, and ACL/signing work.
- The launcher/agent becomes part of the trusted guest image and needs its own tests
  and manifest entry.

## Alternatives

- **QGA only:** quick, but wrong privilege context and no suspended startup.
- **WinRM/SSH into guest:** network attack surface and extra service; rejected.
