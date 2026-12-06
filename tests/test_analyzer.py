from __future__ import annotations

import hashlib
import json
from dataclasses import replace

import pytest

from voron.detection.synthetic import build_synthetic_fragment, demo_event
from voron.errors import (
    EventValidationError,
    FragmentError,
    FragmentOutsideAuthorizedDirError,
    FragmentTooLargeError,
    Sha256MismatchError,
)
from voron.models import ArtifactEvent, artifact_to_cloudevent, utcnow
from voron.pipeline.analyzer import AnalyzerService, evidence_lines
from voron.storage.sqlite_store import SQLiteStore


def test_demo_analyzer_creates_masked_finding(analyzer) -> None:
    result = analyzer.process_demo("mysql_dump")
    assert result.finding is not None
    assert result.created is True
    finding = result.finding
    assert finding.severity.value == "high"
    assert finding.finding_id.startswith("fnd_")
    assert 1 <= len(finding.evidence) <= 5
    blob = json.dumps(finding.model_dump(mode="json"))
    for marker in ("user1@example.com", "DemoPass", "$2b$12$"):
        assert marker not in blob
    assert "metadata-only" in finding.notes
    assert "synthetic-demo-data" in finding.notes


def test_reprocessing_is_idempotent(analyzer, store) -> None:
    first = analyzer.process_demo("credential_pairs")
    second = analyzer.process_demo("credential_pairs")
    assert first.finding is not None
    assert second.finding is not None
    assert first.finding.finding_id == second.finding.finding_id
    assert first.created is True
    assert second.created is False
    assert store.stats()["findings"] == 1
    assert store.outbox_pending_count() == 1


def test_safe_text_creates_no_finding_but_records_artifact(analyzer, store) -> None:
    result = analyzer.process_demo("safe_text")
    assert result.finding is None
    assert result.created is False
    assert store.stats()["artifacts"] == 1
    assert store.stats()["findings"] == 0


def test_outbox_payload_contains_no_raw_secrets(analyzer, store) -> None:
    analyzer.process_demo("credential_pairs")
    pending = store.pending_outbox()
    assert len(pending) == 1
    blob = json.dumps(pending[0]["payload"])
    assert "DemoPass" not in blob
    assert "user1@example.com" not in blob
    assert "ti.finding.created.v1" in blob


def test_cloudevent_processing(analyzer) -> None:
    envelope = artifact_to_cloudevent(demo_event("config_leak"))
    result = analyzer.process_cloudevent(envelope.model_dump(mode="json"))
    assert result.finding is not None
    assert result.origin == "synthetic"


def test_unsupported_cloudevent_type_is_rejected(analyzer) -> None:
    envelope = artifact_to_cloudevent(demo_event("mysql_dump")).model_dump(mode="json")
    envelope["type"] = "ti.unknown.v1"
    with pytest.raises(EventValidationError):
        analyzer.process_cloudevent(envelope)


def test_path_traversal_is_rejected(analyzer) -> None:
    event = demo_event("mysql_dump").model_copy(update={"fragment_ref": "../escape.sql"})
    with pytest.raises(FragmentOutsideAuthorizedDirError):
        analyzer.process_event(event)


def test_absolute_path_is_rejected(analyzer) -> None:
    event = demo_event("mysql_dump").model_copy(update={"fragment_ref": "/etc/passwd"})
    with pytest.raises(FragmentOutsideAuthorizedDirError):
        analyzer.process_event(event)


def test_hash_mismatch_is_rejected(analyzer) -> None:
    event = demo_event("mysql_dump").model_copy(update={"sha256": "b" * 64})
    with pytest.raises(Sha256MismatchError):
        analyzer.process_event(event)


def test_fragment_too_large_is_rejected(settings, store, scanner) -> None:
    authorized = settings.authorized_input_dir
    assert authorized is not None
    (authorized / "big.sql").write_bytes(b"x" * 4096)
    small = replace(settings, max_fragment_bytes=1024)
    service = AnalyzerService(small, store, scanner)
    event = ArtifactEvent(
        source="authorized-test",
        url="https://example.com/case",
        retrieved_at=utcnow(),
        sha256=hashlib.sha256(b"x" * 4096).hexdigest(),
        fragment_ref="big.sql",
    )
    with pytest.raises(FragmentTooLargeError):
        service.process_event(event)


def test_authorized_local_fragment_success(settings, store, scanner) -> None:
    authorized = settings.authorized_input_dir
    assert authorized is not None
    data = build_synthetic_fragment("mysql_dump")
    (authorized / "case-42.sql").write_bytes(data)
    event = ArtifactEvent(
        source="authorized-test",
        url="https://example.com/case-42",
        retrieved_at=utcnow(),
        sha256=hashlib.sha256(data).hexdigest(),
        fragment_ref="case-42.sql",
    )
    result = AnalyzerService(settings, store, scanner).process_event(event)
    assert result.finding is not None
    assert result.origin == "authorized-local"
    assert "synthetic-demo-data" not in result.finding.notes


def test_synthetic_disabled(settings, store, scanner) -> None:
    service = AnalyzerService(replace(settings, demo_mode=False), store, scanner)
    with pytest.raises(FragmentError):
        service.process_event(demo_event("mysql_dump"))


def test_unknown_synthetic_template(analyzer) -> None:
    event = demo_event("mysql_dump").model_copy(
        update={"fragment_ref": "demo.synthetic:does_not_exist"}
    )
    with pytest.raises(FragmentError):
        analyzer.process_event(event)


def test_dlq_payload_is_metadata_only(analyzer, store) -> None:
    event = demo_event("credential_pairs").model_copy(update={"sha256": "c" * 64})
    analyzer.enqueue_dlq(artifact_to_cloudevent(event).model_dump(mode="json"), ValueError("boom"))
    pending = store.pending_outbox()
    assert pending[0]["topic"] == "ti.dlq.v1"
    blob = json.dumps(pending[0]["payload"])
    assert "DemoPass" not in blob
    assert "boom" in blob


def test_evidence_lines_caps_at_five_and_sanitizes() -> None:
    data = build_synthetic_fragment("credential_pairs")
    lines = evidence_lines(data, [], max_lines=5)
    assert len(lines) == 5
    assert "DemoPass" not in "\n".join(lines)


def test_missing_fragment_ref(analyzer) -> None:
    event = demo_event("mysql_dump").model_copy(update={"fragment_ref": None, "metadata": {}})
    with pytest.raises(FragmentError):
        analyzer.process_event(event)


def test_outbox_survives_store_reopen(settings, analyzer) -> None:
    analyzer.process_demo("config_leak")
    reopened = SQLiteStore(settings.database_path)
    assert reopened.outbox_pending_count() == 1
    assert reopened.stats()["findings"] == 1
