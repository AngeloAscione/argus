# ADR-0001: Direct QEMU/KVM control

- Status: Proposed
- Date: 2026-12-24

## Context

The legacy prototype used `libvirt` from Python (`libvirt-python`) and invoked
`sudo qemu-img` plus `virsh qemu-agent-command`. This required privileged host
access, passed JSON/base64 payloads through process argv, and added a daemon
dependency between the orchestrator and QEMU.

## Decision

Use QEMU/KVM directly from Rust:

- QMP over a Unix socket for VM lifecycle and control;
- `qemu-img` invoked with explicit arguments (no shell, no `sudo`);
- QEMU Guest Agent over virtio-serial for service operations;
- a Rust Windows launcher/agent for unprivileged, suspended sample execution.

Keep the hypervisor behind an `argus-hypervisor` port so a libvirt backend can be
added later without changing the domain or orchestrator.

## Consequences

- Fewer daemons and privileges; no `virsh` subprocess and no payload in argv.
- We own QMP request/response handling, timeouts, and cleanup.
- Per-run network setup needs an audited privileged helper or systemd unit, never
  `sudo` inside application code.

## Alternatives

- **libvirt:** mature abstraction, but additional daemon, XML manipulation, and
  privileged configuration. Rejected for the first implementation.
- **Custom VMM:** excessive scope and security risk. Rejected.
