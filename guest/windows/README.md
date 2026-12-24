# Windows guest assets

This directory will contain the reproducible Golden Image pipeline:

- `packer/` — build definition and variables;
- `autounattend/` — Windows unattended installation files;
- `provisioning/` — PowerShell provisioning, Sysmon/Frida/launcher installation;
- `sysmon/` — versioned Sysmon XML configuration;
- `frida/` — versioned guest instrumentation script and API list;
- `argus-launcher/` — Rust Windows launcher crate (separate Cargo workspace).

No Windows ISO, VM image, driver bundle, or sample is stored here. The build
pipeline and manifest are implemented in milestone M3; see
[`../../docs/guest-image.md`](../../docs/guest-image.md).
