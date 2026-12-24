# ADR-0004: Per-run isolated network and simulated egress

- Status: Proposed
- Date: 2026-12-24

## Context

The legacy `win10-net.xml` used `<forward mode='nat'/>` and a shared bridge. This
allowed real Internet egress and mixed traffic between analyses, contradicting the
thesis isolation claims. Dynamic malware analysis still needs to observe network
behavior.

## Decision

Create a network per analysis and support two modes:

- `isolated` (default): no route to Internet, DNS sinkhole, only host→guest
  management traffic for Frida/agent;
- `simulated`: local fake DNS/HTTP/HTTPS (minimal Rust simulator, optionally
  INetSim) with complete capture and no real Internet.

`nat` is forbidden for untrusted samples. Capture runs on the per-run interface
only, with snaplen, rotation, size cap, and a guaranteed cleanup guard.

## Consequences

- Malware cannot reach Internet or host services; tests can prove it.
- Simulated services are detectable and do not reproduce real Internet.
- Research requiring real egress needs a separate approved environment and proxy,
  never the default sandbox profile.

## Alternatives

- **Shared NAT bridge:** simple, rejected for safety and traffic contamination.
- **No network at all:** safest, but misses network behavior; `isolated` is default
  and `simulated` is opt-in per profile.
