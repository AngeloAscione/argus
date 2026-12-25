# ADR-0008: Extensible guest adapter architecture

- Status: Accepted
- Date: 2026-12-25

## Context

The first M2 implementation hardcoded Windows-specific paths and commands
(`C:\...`, `certutil.exe`, `schtasks.exe`, `wevtutil.exe`, the scheduled-task
launcher handshake) inside `QemuHypervisor`. The project needs to support a
Linux Debian guest first while keeping Windows as a secondary profile and
adding further operating systems (for example Android) later.

## Decision

Split the hypervisor into an OS-agnostic core and pluggable guest adapters:

- `QemuHypervisor` owns overlay creation, QEMU launch, QMP, QGA connectivity,
  isolated user-mode networking, cleanup, orphan reconciliation, and PCAP
  artifact collection.
- `argus_hypervisor::guest::GuestAdapter` owns all OS-specific behavior:
  image marker path, sample guest path, optional extra QEMU arguments, sample
  checksum verification, suspended launch handshake, resume, result waiting, and
  OS artifact export.
- `GuestSession` is the minimal guest I/O interface used by adapters
  (`read_small_file`, `write_bytes`, `write_file_from_path`, `download_file`,
  `exec`, `spawn`). `QgaClient` implements it.
- Adapters are selected by `analysis.profile` through a profile-to-adapter map.
  `QemuHypervisor::new` builds the built-in map (`linux`, `windows`) from
  `qemu.profiles`; `QemuHypervisor::with_adapters` accepts a custom map for
  adapters implemented in other crates.
- `VmHandle` carries the selected profile so every lifecycle operation resolves
  the same adapter.
- `GuestProfileConfig` declares `adapter`, golden image, memory, vCPUs,
  `extra_qemu_args`, and adapter-specific `settings`. Adding an OS is a new
  adapter module plus a profile entry, not a change to the hypervisor core.
- The API accepts an optional multipart `profile` field (default from
  `ArgusConfig::default_profile`, validated against configured profiles).

## Consequences

- Linux and Windows share the QEMU/QMP/QGA/network/cleanup core.
- Guest-specific behavior is testable in isolation and visible in profile
  configuration.
- A new OS must implement `GuestAdapter` (or only register a custom one through
  `with_adapters`) and document its image contract and tests.
- Hypervisor tests that construct `VmHandle` and `QemuConfig` include a profile.
- Windows-specific defaults live in `guest/windows.rs`; Linux defaults live in
  `guest/linux.rs` and can be overridden per profile via `settings`.

## Adding a new guest OS

1. Implement `GuestAdapter` (and optionally use a custom `GuestSession` if the
   guest channel is not QGA) in a new module or crate.
2. Register it in `build_default_adapters` or pass a custom map to
   `QemuHypervisor::with_adapters`.
3. Add a `[qemu.profiles.<name>]` entry with `adapter`, `golden_image`,
   `memory_mb`, `vcpus`, and optional `settings`/`extra_qemu_args`.
4. Add a Golden Image pipeline and a smoke/E2E test; include marker and artifact
   paths in the profile documentation.

## Alternatives

- **Enum of OS variants inside `QemuHypervisor`:** simpler initially, but each
  new OS modifies the hypervisor core and cannot be supplied externally.
- **Declarative command templates per OS:** avoids Rust code but cannot express
  different launch handshakes (Windows scheduled task versus Linux `runuser`)
  without a mini-language and is harder to test.
- **One hypervisor implementation per OS:** duplicates overlay/QMP/QGA/network/
  cleanup logic; rejected.
