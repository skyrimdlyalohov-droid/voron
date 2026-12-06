# ADR 0001 — Kafka with a transactional outbox

## Status

Accepted.

## Context

The analyzer must persist a finding and publish it to `ti.findings.v1`. A direct
"write SQLite, then send Kafka" implementation has two failure windows:

1. DB commit succeeds, process crashes before publish -> finding is never
   streamed.
2. Publish succeeds, DB commit fails -> consumers see a finding that does not
   exist locally.

Kafka transactions only cover Kafka, not SQLite. A dual-write transaction is not
available.

## Decision

Use a transactional outbox:

* In one `BEGIN IMMEDIATE` transaction, insert the artifact, finding,
  normalized YARA hits and an `outbox` row containing the CloudEvent.
* Commit, then commit the Kafka consumer offset.
* A relay (`drain_outbox`) publishes pending rows and marks them published.
* On publish failure, increment `attempts`, store `last_error`, and retry later.

## Consequences

Positive:

* At-least-once delivery with no lost findings after a crash.
* Replay is safe because finding IDs are deterministic.
* The outbox also carries DLQ events, so failures are auditable.

Negative:

* Duplicate publishes are possible when the process dies between send and
  `mark_published`; downstream consumers must be idempotent.
* The outbox table needs monitoring (backlog count/age).
* SQLite remains the bottleneck and single point of failure in this profile.

## Alternatives considered

* **Direct producer send** — rejected: loses findings on crash.
* **Kafka transactions + external DB** — rejected: cannot atomically commit
  SQLite and Kafka.
* **Change data capture (Debezium)** — overkill for SQLite and this milestone;
  a reasonable future path with Postgres.
