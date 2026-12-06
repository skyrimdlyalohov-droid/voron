# ADR 0003 — Metadata-only events and masked evidence

## Status

Accepted.

## Context

A voronligence tool can easily become a mirror of stolen data. That creates
legal exposure, re-victimizes data subjects and turns the platform into a target.
At the same time, analysts need enough signal to triage a claim.

## Decision

1. Kafka messages contain metadata, hashes, YARA rule metadata and masked
   evidence only. Raw fragments are never event fields.
2. The analyzer resolves an authorized local fragment by relative reference, or
   generates a synthetic fragment in demo mode.
3. Fragment reads are capped by `MAX_FRAGMENT_BYTES`; scanning is in memory.
4. Evidence is sanitized and capped at five lines. The `Finding` model enforces
   the invariant again at the boundary.
5. YARA hits expose rule, tags, string IDs and offsets — never matched bytes.
6. The fragment SHA-256 must match the event hash; mismatches go to the DLQ.
7. Findings carry TLP and source metadata for provenance.

## Consequences

Positive:

* The platform is defensive by construction, not by policy alone.
* Findings are safe to export via STIX and to show in a portfolio.
* A compromised Kafka topic does not expose a dump.

Negative:

* Some triage detail is intentionally lost (no raw samples, no full rows).
* Masking is regex-based and can miss unusual formats; it is a control, not a
  guarantee.
* Real analysis requires an out-of-band, legally authorized fragment workflow.

## Rejected alternatives

* Store raw fragments encrypted and expose a download API — rejected: creates a
  redistribution channel and a high-value target.
* Store full matched strings in evidence — rejected: leaks credentials/PII.
* Analyze public dumps in place — rejected: legal and ethical scope.
