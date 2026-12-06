"""Analyzer: resolve fragment, verify hash, scan, sanitize, persist, emit."""
from __future__ import annotations

import hashlib
import logging
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from ..bus.kafka import (
    KafkaArtifactConsumer,
    KafkaPublisher,
    drain_outbox,
    ensure_topics,
)
from ..config import Settings
from ..detection.synthetic import build_synthetic_fragment, demo_event
from ..detection.yara_scanner import YaraScanner
from ..errors import (
    EventValidationError,
    FragmentError,
    FragmentNotFoundError,
    FragmentOutsideAuthorizedDirError,
    FragmentTooLargeError,
    Sha256MismatchError,
)
from ..metrics import (
    ANALYSIS_DURATION,
    ANALYSIS_ERRORS,
    ARTIFACTS_PROCESSED,
    FINDINGS_CREATED,
    FINDINGS_STORED,
    OUTBOX_PENDING,
)
from ..models import (
    ArtifactEvent,
    CloudEvent,
    Finding,
    Severity,
    YaraHit,
    finding_to_cloudevent,
    make_finding_id,
    max_severity,
    utcnow,
)
from ..security.sanitizer import sanitize_lines
from ..storage.sqlite_store import SQLiteStore

log = logging.getLogger(__name__)

SYNTHETIC_PREFIXES = ("demo.synthetic:", "synthetic:")


@dataclass(frozen=True)
class AnalysisResult:
    finding: Finding | None
    created: bool
    origin: str
    duration_seconds: float


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def resolve_fragment(event: ArtifactEvent, settings: Settings) -> tuple[bytes, str]:
    """Resolve an authorized local fragment or a synthetic demo fragment.

    Absolute paths, traversal and symlink escapes are rejected. The returned
    bytes never leave this process.
    """
    ref = event.fragment_ref
    if not ref:
        template = event.metadata.get("demo_template")
        if isinstance(template, str) and template:
            ref = f"demo.synthetic:{template}"
    if not ref:
        raise FragmentError("fragment_ref is required")

    if ref.startswith(SYNTHETIC_PREFIXES):
        if not settings.demo_mode:
            raise FragmentError("synthetic fragments are disabled (DEMO_MODE=false)")
        template = ref.split(":", 1)[1]
        try:
            return build_synthetic_fragment(template), "synthetic"
        except KeyError as exc:
            raise FragmentError(str(exc)) from exc

    if "\x00" in ref:
        raise FragmentError("fragment_ref contains a NUL byte")
    if Path(ref).is_absolute():
        raise FragmentOutsideAuthorizedDirError("absolute fragment paths are not allowed")
    if settings.authorized_input_dir is None:
        raise FragmentOutsideAuthorizedDirError(
            "AUTHORIZED_INPUT_DIR is not configured for real fragments"
        )
    base = settings.authorized_input_dir.expanduser().resolve()
    candidate = (base / ref).resolve()
    if not candidate.is_relative_to(base):
        raise FragmentOutsideAuthorizedDirError("fragment_ref escapes AUTHORIZED_INPUT_DIR")
    if not candidate.is_file():
        raise FragmentNotFoundError(f"authorized fragment not found: {ref}")
    if candidate.stat().st_size > settings.max_fragment_bytes:
        raise FragmentTooLargeError(
            f"fragment exceeds {settings.max_fragment_bytes} bytes: {ref}"
        )
    with candidate.open("rb") as handle:
        data = handle.read(settings.max_fragment_bytes + 1)
    if len(data) > settings.max_fragment_bytes:
        raise FragmentTooLargeError(
            f"fragment exceeds {settings.max_fragment_bytes} bytes: {ref}"
        )
    return data, "authorized-local"


def evidence_lines(data: bytes, hits: list[YaraHit], max_lines: int = 5) -> list[str]:
    """Return masked lines around hit offsets, never matched bytes."""
    if max_lines <= 0:
        return []
    offsets = sorted({offset for hit in hits for offset in hit.offsets})
    raw_lines: list[str] = []
    if offsets:
        position = 0
        for raw in data.split(b"\n"):
            end = position + len(raw)
            if any(position <= offset <= end for offset in offsets):
                line = raw.rstrip(b"\r").decode("utf-8", errors="replace")
                if line.strip():
                    raw_lines.append(line)
                if len(raw_lines) >= max_lines:
                    break
            position = end + 1
    if not raw_lines:
        for raw in data.split(b"\n")[:max_lines]:
            line = raw.rstrip(b"\r").decode("utf-8", errors="replace")
            if line.strip():
                raw_lines.append(line)
    return sanitize_lines("\n".join(raw_lines), max_lines=max_lines)


def build_finding(
    event: ArtifactEvent,
    artifact_sha256: str,
    hits: list[YaraHit],
    evidence: list[str],
    origin: str,
) -> Finding:
    severity = max_severity([hit.severity for hit in hits])
    top = min(hits, key=lambda hit: (-_severity_rank(hit.severity), hit.rule))
    title = str(top.meta.get("description") or f"Leak fingerprint: {top.rule}")[:300]
    data_types = sorted(
        {tag.strip() for hit in hits for tag in hit.tags if tag and tag.strip()}
    ) or ["leak-fingerprint"]
    notes = ["metadata-only", "matched-bytes-discarded", f"fragment-origin:{origin}"]
    if origin == "synthetic":
        notes.append("synthetic-demo-data")
    return Finding(
        finding_id=make_finding_id(artifact_sha256, [hit.rule for hit in hits]),
        artifact_sha256=artifact_sha256,
        title=title,
        source=event.source,
        url=event.url,
        retrieved_at=event.retrieved_at,
        severity=severity,
        confidence=min(0.95, 0.55 + 0.08 * len(hits)),
        tlp=event.tlp,
        evidence=evidence,
        yara_hits=hits,
        data_types=data_types,
        notes=notes,
    )


def _severity_rank(severity: Severity) -> int:
    return {
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }[severity]


class AnalyzerService:
    def __init__(self, settings: Settings, store: SQLiteStore, scanner: YaraScanner) -> None:
        self.settings = settings
        self.store = store
        self.scanner = scanner
        OUTBOX_PENDING.set(store.outbox_pending_count())

    def process_event(self, event: ArtifactEvent) -> AnalysisResult:
        started = time.perf_counter()
        stage = "resolve"
        try:
            data, origin = resolve_fragment(event, self.settings)
            stage = "verify"
            actual_sha = sha256_hex(data)
            if actual_sha != event.sha256:
                raise Sha256MismatchError(
                    f"declared {event.sha256} does not match fragment {actual_sha}"
                )
            stage = "scan"
            hits = self.scanner.scan(data)
            if not hits:
                self.store.record_artifact(event)
                ARTIFACTS_PROCESSED.labels(source=event.source[:64], outcome="no_hits").inc()
                return AnalysisResult(
                    finding=None,
                    created=False,
                    origin=origin,
                    duration_seconds=time.perf_counter() - started,
                )

            stage = "persist"
            finding = build_finding(
                event=event,
                artifact_sha256=actual_sha,
                hits=hits,
                evidence=evidence_lines(
                    data, hits, max_lines=self.settings.max_evidence_lines
                ),
                origin=origin,
            )
            cloud_event = finding_to_cloudevent(finding)
            created = self.store.save_finding(
                finding,
                event=event,
                outbox_topic=self.settings.kafka_topic_findings,
                outbox_key=finding.finding_id,
                outbox_payload=cloud_event.model_dump(mode="json"),
                outbox_headers={
                    "ce-specversion": "1.0",
                    "ce-type": cloud_event.type,
                    "ce-source": cloud_event.source,
                },
            )
            if created:
                FINDINGS_CREATED.labels(severity=finding.severity.value).inc()
            FINDINGS_STORED.set(self.store.stats()["findings"])
            OUTBOX_PENDING.set(self.store.outbox_pending_count())
            ARTIFACTS_PROCESSED.labels(
                source=event.source[:64], outcome="match" if created else "duplicate"
            ).inc()
            log.info(
                "artifact_analyzed",
                extra={"event_id": event.event_id, "finding_id": finding.finding_id},
            )
            return AnalysisResult(
                finding=finding,
                created=created,
                origin=origin,
                duration_seconds=time.perf_counter() - started,
            )
        except Exception:
            ARTIFACTS_PROCESSED.labels(source=event.source[:64], outcome="error").inc()
            ANALYSIS_ERRORS.labels(stage=stage).inc()
            raise
        finally:
            ANALYSIS_DURATION.observe(time.perf_counter() - started)

    def process_cloudevent(self, payload: dict[str, Any]) -> AnalysisResult:
        try:
            if "specversion" in payload:
                envelope = CloudEvent.model_validate(payload)
                if envelope.type != "ti.artifact.discovered.v1":
                    raise EventValidationError(f"unsupported event type: {envelope.type}")
                event = ArtifactEvent.model_validate(envelope.data)
            else:
                event = ArtifactEvent.model_validate(payload)
        except ValidationError as exc:
            raise EventValidationError(str(exc)) from exc
        return self.process_event(event)

    def process_demo(self, template: str = "mysql_dump", sequence: int = 0) -> AnalysisResult:
        return self.process_event(demo_event(template=template, sequence=sequence))

    def enqueue_dlq(self, payload: dict[str, Any], error: Exception) -> None:
        data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
        event_id = data.get("event_id") if isinstance(data, dict) else None
        envelope = CloudEvent(
            id=str(event_id or utcnow().timestamp()),
            source="voron/analyzer",
            type="ti.artifact.failed.v1",
            time=utcnow(),
            subject=data.get("sha256") if isinstance(data, dict) else None,
            data={
                "event_id": event_id,
                "source": data.get("source") if isinstance(data, dict) else None,
                "sha256": data.get("sha256") if isinstance(data, dict) else None,
                "error_type": type(error).__name__,
                "error": str(error)[:500],
                "failed_at": datetime.now(UTC).isoformat(),
            },
        )
        self.store.enqueue_outbox(
            topic=self.settings.kafka_topic_dlq,
            key=str(event_id or "unknown"),
            payload=envelope.model_dump(mode="json"),
            headers={"ce-type": envelope.type},
        )
        ANALYSIS_ERRORS.labels(stage="dlq").inc()
        OUTBOX_PENDING.set(self.store.outbox_pending_count())


async def run_consumer(
    settings: Settings,
    store: SQLiteStore | None = None,
    scanner: YaraScanner | None = None,
    max_messages: int | None = None,
) -> int:
    """Consume artifact events until cancelled or ``max_messages`` is reached."""
    store = store or SQLiteStore(settings.database_path)
    scanner = scanner or YaraScanner(settings.rules_dir)
    service = AnalyzerService(settings, store, scanner)
    publisher = KafkaPublisher(
        settings.kafka_bootstrap_servers,
        client_id=settings.kafka_client_id,
    )
    consumer = KafkaArtifactConsumer(
        settings.kafka_bootstrap_servers,
        topic=settings.kafka_topic_artifacts,
        group_id=settings.kafka_group_id,
        client_id=settings.kafka_client_id,
    )
    await ensure_topics(
        settings.kafka_bootstrap_servers,
        [
            settings.kafka_topic_artifacts,
            settings.kafka_topic_findings,
            settings.kafka_topic_dlq,
        ],
    )
    await publisher.start()
    await consumer.start()
    processed = 0
    try:
        async for message in consumer:
            payload = message.value
            routable = True
            try:
                result = service.process_cloudevent(payload)
                log.info(
                    "kafka_message_processed",
                    extra={
                        "finding_id": (
                            result.finding.finding_id if result.finding else None
                        ),
                        "topic": message.topic,
                        "partition": message.partition,
                        "offset": message.offset,
                    },
                )
            except Exception as exc:  # noqa: BLE001 - every failure goes to DLQ
                log.error(
                    "kafka_message_failed",
                    extra={
                        "topic": message.topic,
                        "partition": message.partition,
                        "offset": message.offset,
                    },
                )
                try:
                    service.enqueue_dlq(payload, exc)
                except Exception:  # pragma: no cover - DB unavailable
                    routable = False
                    log.exception("dlq_enqueue_failed")
            if routable:
                try:
                    await drain_outbox(store, publisher)
                except Exception:  # pragma: no cover - Kafka unavailable
                    log.exception("outbox_drain_failed")
                await consumer.commit()
            processed += 1
            if max_messages is not None and processed >= max_messages:
                break
    finally:
        await consumer.stop()
        await publisher.stop()
    return processed
