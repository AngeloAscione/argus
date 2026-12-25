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

## Implementation note (M2)

For the first implementation, `isolated` is realized per-run with QEMU user-mode
networking and `restrict=on`, which prevents guest→host and guest→Internet
reachability. The only forwarding rule is a loopback `hostfwd` to guest port
27042 for management (Frida). QEMU `filter-dump` captures the netdev into a
per-run `traffic.pcap` without host privileges. A per-run network namespace or
bridge remains an option for `simulated`/multi-host profiles and can replace the
backend behind the same policy without enabling NAT.

## Implementation note (M5)

`simulated` is implemented with per-run QEMU `guestfwd` rules from
`10.0.2.100:80` / `:443` to loopback HTTP/TLS responders started by the
hypervisor (`argus-hypervisor::simulator`); `restrict=on` remains enabled and no
NAT or shared bridge exists. The API accepts `network_mode` (`isolated` default,
`simulated`; `nat` and unknown modes are rejected). Capture uses
`filter-dump,maxlen=<snaplen>` and a monitor stops the dump object at
`qemu.capture_max_bytes` with `truncated=true`.

## Consequences

- Malware cannot reach Internet or host services; tests can prove it.
- Simulated services are detectable and do not reproduce real Internet.
- Research requiring real egress needs a separate approved environment and proxy,
  never the default sandbox profile.

## Alternatives

- **Shared NAT bridge:** simple, rejected for safety and traffic contamination.
- **No network at all:** safest, but misses network behavior; `isolated` is default
  and `simulated` is opt-in per profile.
