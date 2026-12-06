"""Prometheus metrics.

Metrics are module-level singletons so importing the API twice (tests, reload)
does not raise duplicate-registration errors.
"""
from __future__ import annotations

from prometheus_client import Counter, Gauge, Histogram

ARTIFACTS_PROCESSED = Counter(
    "voron_artifacts_processed_total",
    "Artifact events processed by the analyzer",
    ["source", "outcome"],
)
FINDINGS_CREATED = Counter(
    "voron_findings_created_total",
    "New findings persisted",
    ["severity"],
)
ANALYSIS_ERRORS = Counter(
    "voron_analysis_errors_total",
    "Analyzer failures by stage",
    ["stage"],
)
ANALYSIS_DURATION = Histogram(
    "voron_analysis_duration_seconds",
    "End-to-end analysis duration",
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10),
)
OUTBOX_PENDING = Gauge(
    "voron_outbox_pending",
    "Outbox rows not yet published to Kafka",
)
FINDINGS_STORED = Gauge(
    "voron_findings_stored",
    "Findings currently stored in SQLite",
)
