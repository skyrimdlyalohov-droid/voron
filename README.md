# Voron

**Voron** is a metadata-only, event-driven defensive leak intelligence platform.
It ingests
**metadata about artifacts** (never third-party dumps), fingerprints authorized
local fragments in memory, stores masked findings in SQLite, exposes them over
FastAPI, and emits CloudEvents to Kafka.

> **Scope:** defensive and legal use only. No downloading, storing or
> redistributing stolen data. Raw fragments are read only from an explicitly
> authorized local directory (or generated synthetically) and are discarded
> after scanning. Reports contain at most five masked evidence lines.

## What this demonstrates

| Area | Implementation |
|---|---|
| Event streaming | Apache Kafka KRaft, versioned topics, consumer groups, manual commits, DLQ, transactional outbox |
| Detection | YARA structural rules, metadata-only hits (rule/tags/offsets, no matched bytes) |
| Data minimization | PII/secret sanitizer, evidence cap, hash verification, no raw fragment in Kafka |
| Storage | SQLite WAL, migrations, FTS5 search with LIKE fallback, normalized YARA hits, idempotent writes |
| API | FastAPI + OpenAPI 3.1, health/readiness, Prometheus metrics, STIX 2.1 export |
| Delivery | Docker Compose, Kubernetes (kind + Strimzi + Helm), non-root container, pinned images, Makefile, pytest suite |
| Security posture | Pod Security `restricted`, dropped capabilities, read-only rootfs, NetworkPolicy, PDB, RWO single-writer SQLite |
| Standards | CloudEvents 1.0, STIX 2.1, TLP 2.0, AsyncAPI 3.0, OpenAPI 3.1, OCSF/OTel/Sigma roadmap |

## Architecture

```mermaid
flowchart LR
    C[collector / demo producer] -->|CloudEvent: metadata only| A[(ti.artifacts.v1)]
    A --> K[Kafka KRaft]
    K --> AN[analyzer]
    AN -->|resolve authorized or synthetic fragment| Y[YARA + sanitizer]
    Y --> DB[(SQLite WAL + FTS5)]
    DB -->|transactional outbox| K2[(ti.findings.v1)]
    AN -->|failures| D[(ti.dlq.v1)]
    DB --> API[FastAPI / OpenAPI / metrics]
    API --> STIX[STIX 2.1 bundle]
```

The analyzer verifies that the fragment SHA-256 matches the event before
scanning. A mismatch, path escape, oversize fragment or malformed event is
routed to `ti.dlq.v1` without echoing raw content.

## Quickstart (no Kafka required)

```bash
cd ~/voron
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

.venv/bin/voron doctor
.venv/bin/voron migrate
.venv/bin/voron demo
.venv/bin/voron api --port 8010
# open http://localhost:8010/docs
```

`demo` generates four synthetic artifacts (`mysql_dump`, `credential_pairs`,
`config_leak`, `safe_text`), scans them, stores masked findings and shows the
idempotent finding IDs.

## Quickstart with Kafka and Docker Compose

```bash
make up            # Kafka + topic init + API (:8080) + analyzer
make demo-kafka    # publish synthetic artifacts
make logs          # follow API/analyzer logs
make stix          # write build/stix-bundle.json
make down
```

Local endpoints:

| Service | URL |
|---|---|
| API docs | http://localhost:8080/docs |
| OpenAPI | http://localhost:8080/openapi.json |
| Metrics | http://localhost:8080/metrics |
| Health | http://localhost:8080/healthz |
| Kafka (host) | `localhost:9094` |
| Kafka (containers) | `kafka:29092` |

The analyzer also serves Prometheus metrics on port `9100` inside the Compose
network (used by its healthcheck and available to a scraper).

## Quickstart on Kubernetes (kind + Strimzi + Helm)

This is a full local cluster demo: KRaft Kafka managed by Strimzi, the app
packaged as a Helm chart, and Pod Security `restricted` enforced on the app
namespace.

```bash
make tools         # pinned kubectl/kind/helm into .tools/bin (SHA-256 verified)
make helm-lint     # lint and render the chart
make k8s-up        # kind cluster + Strimzi + Kafka + topics + image + release
make k8s-status    # nodes, Kafka, deployments, services, PVC, PDB, NetworkPolicy
make k8s-demo      # publish synthetic events inside the cluster
make k8s-down      # delete the kind cluster
```

| Pinned tool | Version | Source |
|---|---|---|
| kubectl | v1.37.3 | `dl.k8s.io` |
| kind | v0.33.0 | `kind.sigs.k8s.io` |
| Helm | v4.3.2 | `get.helm.sh` |
| Strimzi | 1.3.1 | `https://strimzi.io/charts/` |
| Kafka | 4.3.2 (KRaft) | Strimzi-managed |

The kind config maps NodePort `30080` to host `8081`, so the API is available
at `http://localhost:8081`. Alternatively:

```bash
make k8s-forward   # port-forward to http://localhost:8080
```

Kubernetes design notes:

* the app namespace enforces **Pod Security `restricted`**; containers run as
  UID/GID 10001, drop all capabilities, disable privilege escalation, use a
  read-only root filesystem and `RuntimeDefault` seccomp;
* API liveness `/healthz`, readiness `/readyz`; analyzer liveness on its metrics
  port `9100`, readiness on `/metrics`;
* default-deny **NetworkPolicy**: DNS to `kube-system`, Kafka `9092` to the
  `kafka` namespace, API `8000` for the demo NodePort;
* one **ReadWriteOnce PVC** is shared by API and analyzer on the single kind
  node; `strategy: Recreate` prevents concurrent rollouts. SQLite is a
  single-writer store — this is a deliberate trade-off, not an HA design;
* kind ships kindnet, which does not enforce NetworkPolicy, so the manifests are
  validated but only enforced on a CNI that supports policy.

See [deploy/k8s/README.md](deploy/k8s/README.md) for the full walkthrough.

## CLI

```text
voron doctor                 # prerequisites, rules, SQLite, FTS5, Kafka reachability
voron migrate                # apply SQLite migrations
voron demo                   # synthetic end-to-end analysis (no Kafka)
voron analyze --demo-template mysql_dump
voron analyze --input event.json
voron api                    # FastAPI/uvicorn
voron stats                  # counts, severities, top rules, outbox backlog
voron export-stix -o bundle.json
voron kafka-init             # create topics
voron publish-demo --count 8 # produce CloudEvents to ti.artifacts.v1
voron consume                # Kafka consumer with manual commits + DLQ
voron outbox-drain           # relay unpublished outbox rows
```

## API

| Endpoint | Purpose |
|---|---|
| `GET /healthz` | liveness |
| `GET /readyz` | SQLite readiness |
| `GET /metrics` | Prometheus text exposition |
| `GET /v1/findings?severity=high&q=dump` | paginated findings + FTS search |
| `GET /v1/findings/{finding_id}` | one finding |
| `GET /v1/stats` | store statistics |
| `POST /v1/analyze` | synchronous analysis (demo/support) |
| `GET /v1/stix/bundle` | STIX 2.1 bundle |

Example finding shape:

```json
{
  "finding_id": "fnd_…",
  "artifact_sha256": "…",
  "title": "MySQL dump header plus dump statements",
  "severity": "high",
  "confidence": 0.71,
  "tlp": "TLP:AMBER",
  "evidence": ["INSERT INTO `users` VALUES (1,'u***@example.com','[REDACTED_HASH]','Customer 1');"],
  "yara_hits": [{"rule": "SQL_Dump_MySQL", "tags": ["sql_dump"], "offsets": [0, 165]}],
  "data_types": ["credentials_dump", "sql_dump"],
  "notes": ["metadata-only", "matched-bytes-discarded", "fragment-origin:synthetic"]
}
```

## Event contract

A CloudEvents 1.0 envelope with a Pydantic `ArtifactEvent` payload:

```json
{
  "specversion": "1.0",
  "id": "…",
  "source": "voron/collector",
  "type": "ti.artifact.discovered.v1",
  "time": "2026-12-06T12:00:00Z",
  "subject": "<sha256>",
  "data": {
    "event_id": "…",
    "source": "public-metadata",
    "url": "https://example.com/notice",
    "retrieved_at": "2026-12-06T12:00:00Z",
    "kind": "metadata",
    "sha256": "<sha256>",
    "size": 1234,
    "tlp": "TLP:AMBER",
    "metadata": {},
    "fragment_ref": "demo.synthetic:mysql_dump"
  }
}
```

`fragment_ref` is either `demo.synthetic:<template>` or a **relative** path
under `AUTHORIZED_INPUT_DIR`. Absolute paths and traversal are rejected.

## Authorized local fragments

```bash
export DEMO_MODE=false
export AUTHORIZED_INPUT_DIR=/srv/ir/authorized
# fragment_ref: case-42/export-fragment.sql
```

Only point this at material you are legally authorized to inspect. The
analyzer caps reads at `MAX_FRAGMENT_BYTES` (default 5 MiB), scans in memory,
and persists only masked lines, hashes and rule metadata.

## Data model

* `artifacts` — event metadata, unique by SHA-256.
* `findings` — deterministic `fnd_` ID from artifact SHA-256 + sorted rule set.
* `finding_yara_hits` — normalized rule/severity/offsets for dashboards.
* `findings_fts` — FTS5 index; search falls back to LIKE when unavailable.
* `outbox` — findings and DLQ events queued atomically with the finding write.

Deterministic IDs make replay safe: re-processing the same artifact and rule
set returns the existing finding and does not duplicate the outbox row.

## Tests

```bash
.venv/bin/pytest -q
.venv/bin/ruff check src tests
```

The suite covers sanitizer invariants, YARA no-matched-bytes behavior, SQLite
migrations/FTS5/outbox/idempotency, fragment path safety, analyzer outcomes,
API endpoints and STIX export. Kafka integration tests are marked
`integration` and require a broker.

## Repository layout

```text
src/voron/
  api/            FastAPI app
  bus/            Kafka producer/consumer, outbox relay
  detection/      YARA scanner, synthetic fragments
  pipeline/       analyzer, STIX export
  security/       PII/secret sanitizer
  storage/        SQLite store + migrations
rules/            structural YARA rules
deploy/
  helm/voron/  app chart (workloads, PVC, probes, NetworkPolicy, PDB)
  k8s/              kind config, Strimzi Kafka + topics
scripts/          pinned tool installer
docs/             architecture, threat model, standards, ADRs, AsyncAPI
tests/            unit/API tests
```

## Roadmap

1. **Observability:** OpenTelemetry traces, Prometheus rules, Grafana dashboard,
   Kafka lag and outbox backlog SLOs.
2. **Supply chain:** Trivy, CycloneDX SBOM, Cosign signing, kubeconform,
   Kyverno/OPA policies, SLSA provenance.
3. **Interop:** TAXII 2.1 server, MISP export, OCSF schema, Sigma rules,
   optional Zeek/Suricata/PCAPNG metadata adapters.
4. **Scale-out:** Postgres adapter and multi-replica analyzer; SQLite remains
   the single-writer local/demo profile.

See [docs/architecture.md](docs/architecture.md),
[docs/threat-model.md](docs/threat-model.md),
[docs/standards.md](docs/standards.md) and [docs/adr](docs/adr).

## License

MIT. Use only within your legal and contractual authority.
