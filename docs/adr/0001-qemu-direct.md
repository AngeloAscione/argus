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

## Implementation note (M2)

`QemuHypervisor` uses `qemu-img create -f qcow2 -F qcow2 -b <golden> <overlay>`,
QMP over a Unix socket for capabilities/status/quit, QGA over the virtio-serial
chardev socket for guest file/exec operations, and a restricted QEMU user-mode
network (no NAT) for isolation. `qemu-img` and QEMU are invoked through argument
vectors without a shell or sudo.

## Consequences

- Fewer daemons and privileges; no `virsh` subprocess and no payload in argv.
- We own QMP request/response handling, timeouts, and cleanup.
- Per-run network setup needs an audited privileged helper or systemd unit, never
  `sudo` inside application code.

## Alternatives

- **libvirt:** mature abstraction, but additional daemon, XML manipulation, and
  privileged configuration. Rejected for the first implementation.
- **Custom VMM:** excessive scope and security risk. Rejected.
