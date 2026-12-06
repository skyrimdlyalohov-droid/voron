# Architecture

## Context

Leak intelligence often starts with a public claim that some database is
circulating. The defensive question is not "can we download the dump?" but
"what metadata can we collect legally, and how do we turn it into a repeatable,
auditable finding without becoming a redistribution channel?"

This platform therefore separates **metadata transport** from **fragment
analysis**:

* Kafka carries metadata events only.
* The analyzer resolves a fragment from an authorized local directory, or
  generates a synthetic demo fragment.
* Fragments are scanned in memory, capped by size, and never persisted.
* Findings contain hashes, rule metadata and at most five masked evidence lines.

## Components

| Component | Responsibility | Failure behavior |
|---|---|---|
| collector / demo producer | publish `ArtifactEvent` in a CloudEvents envelope | retries producer; no local raw data |
| Kafka KRaft | durable `ti.artifacts.v1`, `ti.findings.v1`, `ti.dlq.v1` | consumer replays from committed offsets |
| analyzer | resolve, hash-verify, YARA scan, sanitize, persist | malformed or unsafe events go to DLQ |
| SQLite | findings, artifacts, normalized hits, FTS5, outbox | WAL + busy timeout; single writer |
| outbox relay | publish committed findings/DLQ rows | retried until published |
| FastAPI | read API, stats, STIX export, metrics | read-only; readiness checks SQLite |

## Event flow

```mermaid
sequenceDiagram
    participant P as Producer
    participant K as Kafka
    participant A as Analyzer
    participant S as SQLite
    participant O as Outbox relay
    participant API as FastAPI

    P->>K: ti.artifacts.v1 / CloudEvent (metadata)
    K->>A: artifact event (manual commit)
    A->>A: resolve fragment (authorized or synthetic)
    A->>A: SHA-256 verify + YARA scan
    A->>A: mask evidence, cap at 5 lines
    A->>S: BEGIN IMMEDIATE
    Note over A,S: artifact + finding + YARA hits + outbox row
    A->>S: COMMIT
    A->>K: consumer commit
    O->>S: SELECT pending outbox
    O->>K: ti.findings.v1 / CloudEvent
    O->>S: mark published
    API->>S: read findings / stats
```

The ordering is deliberate. The database commit happens before the Kafka
consumer offset commit. If the process dies after the database commit but
before the producer send, the outbox row survives and is replayed. If the
producer send succeeds but the process dies before `mark_published`, the
finding is published twice; deterministic finding IDs make downstream
consumers idempotent.

## Determinism and idempotency

```text
finding_id = "fnd_" + sha256(artifact_sha256 + ":" + "|".join(sorted(rules)))[:32]
```

* Same artifact + same rule set -> same finding ID.
* `INSERT ... ON CONFLICT(finding_id) DO NOTHING` makes replay a no-op.
* The artifact table is unique by SHA-256 and event ID.
* Duplicate Kafka delivery does not create duplicate outbox rows.

## SQLite design

SQLite is the deliberate default for a local-first, single-writer deployment.
It is not presented as an HA database.

* WAL mode for concurrent readers and one writer.
* `busy_timeout` and per-operation connections for API worker threads.
* Migrations are numbered SQL files tracked in `schema_migrations`.
* FTS5 provides finding search. If the SQLite build lacks FTS5, the store logs
  a warning and falls back to `LIKE`.
* JSON columns preserve the full finding; `finding_yara_hits` provides
  normalized rule statistics.
* `BEGIN IMMEDIATE` protects the finding + outbox transaction.

For Kubernetes, use one analyzer replica, a ReadWriteOnce PVC and
`strategy: Recreate`. Multiple API replicas may read the same volume only if the
storage class supports safe multi-pod access; the production scale-out path is
the Postgres adapter, not SQLite on a shared network filesystem.

## Trust boundaries

```mermaid
flowchart TB
    subgraph untrusted[Untrusted]
      PUB[Public leak claims / metadata]
      EVT[Kafka event payload]
    end
    subgraph controlled[Controlled]
      AUTH[(AUTHORIZED_INPUT_DIR<br/>legal approval required)]
      K[(Kafka)]
      AN[Analyzer]
      DB[(SQLite)]
      API[FastAPI]
    end
    PUB -->|metadata only| K
    EVT --> K
    K --> AN
    AUTH -->|relative ref, size cap| AN
    AN -->|masked finding + hash| DB
    DB --> API
```

The main trust boundary is the fragment resolver. Absolute paths, `..`
traversal and symlink escapes are rejected after `Path.resolve()`. Only a
relative path under `AUTHORIZED_INPUT_DIR` is accepted. The analyzer also
verifies that the fragment bytes match the SHA-256 declared in the event.

## Observability

Current:

* Structured JSON logs with event/finding/topic/partition/offset fields.
* Prometheus counters/histograms/gauges at `/metrics`.
* Store statistics at `/v1/stats`.

Planned:

* OpenTelemetry traces across producer, analyzer and API.
* Kafka consumer lag and outbox age dashboards.
* SLOs: analysis p95 latency, DLQ rate, outbox backlog, finding write errors.

## Scaling path

1. **Now:** SQLite, one analyzer, Compose or a single Kubernetes pod.
2. **Next:** Postgres adapter, multiple analyzer replicas in one consumer group,
   partitioned topics keyed by artifact SHA-256.
3. **Later:** schema registry (Avro/Protobuf), TAXII server, MISP/OCSF adapters,
   object storage for opaque authorized fragments with short-lived access.
