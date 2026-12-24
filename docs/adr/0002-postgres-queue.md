# ADR-0002: Database-backed job queue

- Status: Proposed
- Date: 2026-12-24

## Context

The legacy API used FastAPI `BackgroundTasks`, so analyses ran in the web process
with no durable state, no concurrency control, and no recovery after restart.
The target needs persistent submissions, worker leases, cancellation, and crash
reconciliation without introducing an avoidable second state store.

## Decision

Use PostgreSQL as both the source of truth and the job queue:

- `analyses` rows carry status, attempts, worker lease, heartbeat, and cancellation;
- workers claim jobs with `SELECT ... FOR UPDATE SKIP LOCKED`;
- expired leases are requeued only before sample execution, otherwise marked failed;
- all state transitions occur in transactions.

Redis/RabbitMQ are not introduced for the first release.

## Consequences

- One transactional source of truth; no dual-write consistency between DB and broker.
- Queue throughput is bounded by PostgreSQL; sufficient for one host / few workers.
- If throughput later requires an external broker, an outbox pattern must preserve
  DB as the source of truth.

## Alternatives

- **Redis + Celery-like queue:** extra service and consistency problem; not needed
  while VM concurrency is the bottleneck.
- **In-process channels:** not durable; rejected.
