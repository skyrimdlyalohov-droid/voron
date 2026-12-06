# Threat model (STRIDE)

## Assets

1. **Authorized fragments** — the highest-risk data. Must never be copied,
   persisted, logged or published.
2. **Findings and evidence** — masked but still potentially sensitive.
3. **Source metadata** — URLs, timestamps, TLP, collector identity.
4. **Platform integrity** — rules, images, Kafka topics, SQLite database.
5. **Reputation and legal standing** — the platform must not become a leak
   distribution service.

## Actors

* Defensive analyst / IR team (authorized).
* Collector service (semi-trusted automation).
* Kafka broker and consumer group.
* API reader (internal or partner, TLP-scoped).
* External adversary who can publish claims or craft events.
* Insider with filesystem or cluster access.

## Trust boundaries

| Boundary | Crossing | Control |
|---|---|---|
| public claim -> event | metadata extraction | no attachment download, URL allowlist, TLP |
| event -> analyzer | Kafka payload | schema validation, size limits, no raw bytes |
| filesystem -> analyzer | authorized fragment | relative path, root confinement, size cap, hash verify |
| analyzer -> database | finding | sanitizer, 5-line cap, deterministic ID |
| database -> Kafka | outbox | masked payload only, no fragment |
| database -> API | read | no write endpoints for raw data, TLP field |
| image -> runtime | deployment | non-root user, pinned base image, supply-chain roadmap |

## STRIDE analysis

| Threat | Scenario | Mitigation | Residual risk |
|---|---|---|---|
| **Spoofing** | Attacker submits an event claiming a trusted source | source validation, allowlist, CloudEvents `source`, signatures in roadmap | metadata can still be wrong; analyst verification required |
| **Tampering** | Event hash or fragment changed in transit | SHA-256 verification against declared hash; Kafka TLS/ACL in production | hash collision infeasible; compromised producer not solved |
| **Repudiation** | Analyst denies creating a finding | event ID, finding ID, outbox and structured logs | centralized audit log is roadmap |
| **Information disclosure** | Raw dump, PII or secret appears in Kafka, SQLite, logs or API | no raw fragments in events; in-memory scan; sanitizer; 5-line cap; no matched bytes; no raw logging | regex masking is not perfect; legal review required |
| **Denial of service** | Huge fragment, expensive YARA rule, event flood | `MAX_FRAGMENT_BYTES`, YARA timeout, Kafka backpressure, DLQ | rate limiting and quotas are roadmap |
| **Elevation of privilege** | `fragment_ref` points to `/etc/shadow` or escapes the root | reject absolute paths; resolve + `is_relative_to`; reject NUL; only files under authorized root | OS-level read permissions still matter |
| **Path traversal** | `../../secrets` in `fragment_ref` | resolved-path containment check | symlink race is reduced by resolving before open; production should use `openat`/O_NOFOLLOW |
| **Supply chain** | Malicious base image or dependency | pinned requirements, official images, Trivy/SBOM/Cosign roadmap | not yet enforced in CI |
| **Data poisoning** | Adversary crafts a file to trigger misleading rules | structural rules, confidence score, analyst review, no automatic attribution | false positives remain possible |
| **Legal/scope violation** | Operator points the platform at stolen data | explicit `AUTHORIZED_INPUT_DIR`, docs, synthetic default, TLP | policy and human authorization cannot be automated |

## Privacy controls

* Evidence is sanitized by `sanitize_sample` before it enters a model.
* The `Finding` model re-applies masking and caps evidence at five lines.
* Emails are reduced to `first-letter***@domain`; hashes, keys, tokens and
  private-key blocks are replaced; IPv4 is reduced to two octets; cards keep
  only the first/last four digits.
* YARA stores rule names, tags, string identifiers and offsets — never matched
  bytes.
* API responses are read-only and carry TLP.

## Out of scope

* Downloading, indexing or redistributing stolen datasets.
* Automated attribution to a threat actor.
* Notifying data subjects.
* Legal advice. The platform supports an authorized workflow; it does not grant
  authorization.

## Review triggers

Revisit this model when adding: real collectors, object storage, TAXII/MISP
servers, multi-tenant access, LLM summarization, or any endpoint that accepts
raw bytes.
