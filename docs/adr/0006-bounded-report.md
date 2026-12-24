# ADR-0006: Bounded report with NDJSON artifacts

- Status: Proposed
- Date: 2026-12-24

## Context

The legacy report embedded a Sysmon timeline in one JSON file, while API traces
were a separate flat JSON. Event volume can grow to hundreds of thousands of entries;
embedding everything in a single report blocks the UI and inflates memory/response
size. PCAP files already reached hundreds of MB in the prototype.

## Decision

- Keep `report.json` bounded: summary counters, IOCs, findings, process tree summary,
  artifact manifest, provenance, truncation flags.
- Store full normalized events, API calls, and network observations as NDJSON
  artifacts; raw EVTX and PCAP remain separate binary artifacts.
- Expose events through paginated/filtered API endpoints and artifact streaming;
  never load the full event stream into the API process.

## Consequences

- Predictable report size and UI responsiveness.
- Clients need multiple requests to inspect full evidence.
- Artifact manifest and SHA-256 integrity checks become mandatory.

## Alternatives

- **Single JSON with all events:** simple export, but unbounded memory and response
  sizes; rejected.
- **Database-only events:** flexible queries but complicated archival/export and
  duplication of evidence; artifacts remain canonical.
