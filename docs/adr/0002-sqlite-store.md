# ADR 0002 — SQLite as the local metadata store

## Status

Accepted for the local/demo and single-writer profile.

## Context

The project needs durable findings, full-text search, migrations and tests with
minimal operational overhead. The portfolio goal is to show deliberate storage
engineering, not to pretend SQLite is an HA database.

## Decision

Use SQLite with:

* WAL journal mode.
* `busy_timeout` and per-operation connections.
* Numbered SQL migrations tracked in `schema_migrations`.
* FTS5 for search, with a `LIKE` fallback when FTS5 is unavailable.
* `BEGIN IMMEDIATE` for the finding + outbox transaction.
* A storage API that can later be implemented by Postgres.

In Kubernetes: one analyzer replica, ReadWriteOnce PVC, `strategy: Recreate`.

## Consequences

Positive:

* Zero external dependency for local development and CI.
* Easy backup (single file + WAL checkpoint).
* Excellent read performance for a small findings corpus.
* FTS5 is sufficient for portfolio-scale search.

Negative:

* One writer. Concurrent writers serialize or return `SQLITE_BUSY`.
* Not safe on many network filesystems.
* No horizontal write scaling, replication or fine-grained roles.
* API and analyzer must share a local filesystem in the Compose profile.

## Scale-out path

Introduce a `FindingStore` protocol and a Postgres implementation when any of
these become true: multiple analyzer replicas, multi-node Kubernetes, partner
access, or sustained write contention. Keep SQLite as the default for demos and
tests.
