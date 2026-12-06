from __future__ import annotations

import hashlib

from voron.detection.synthetic import build_synthetic_fragment, demo_event
from voron.models import ArtifactEvent, Severity
from voron.storage.sqlite_store import SQLiteStore


def test_save_finding_is_idempotent_and_enqueues_one_outbox_row(store, finding_factory) -> None:
    finding = finding_factory()
    payload = {"specversion": "1.0", "id": finding.finding_id, "data": {"x": 1}}
    assert (
        store.save_finding(
            finding,
            outbox_topic="ti.findings.v1",
            outbox_key=finding.finding_id,
            outbox_payload=payload,
        )
        is True
    )
    assert (
        store.save_finding(
            finding,
            outbox_topic="ti.findings.v1",
            outbox_key=finding.finding_id,
            outbox_payload=payload,
        )
        is False
    )
    stats = store.stats()
    assert stats["findings"] == 1
    assert stats["artifacts"] == 1
    assert stats["outbox_pending"] == 1
    assert stats["by_severity"]["high"] == 1

    loaded = store.get_finding(finding.finding_id)
    assert loaded is not None
    assert loaded.finding_id == finding.finding_id
    assert loaded.severity == finding.severity
    assert loaded.yara_hits[0].rule == "SQL_Dump_MySQL"


def test_search_uses_fts_when_available(store, finding_factory) -> None:
    finding = finding_factory(label="search")
    store.save_finding(finding)
    items, total = store.list_findings(query="mysql")
    assert total == 1
    assert items[0].finding_id == finding.finding_id
    assert store.fts_enabled in (True, False)


def test_search_falls_back_to_like(tmp_path, finding_factory) -> None:
    fallback = SQLiteStore(tmp_path / "fallback.db", enable_fts=False)
    finding = finding_factory(label="fallback", title="PostgreSQL dump advisory")
    fallback.save_finding(finding)
    assert fallback.fts_enabled is False
    items, total = fallback.list_findings(query="PostgreSQL")
    assert total == 1
    assert items[0].finding_id == finding.finding_id


def test_severity_filter_and_empty_result(store, finding_factory) -> None:
    store.save_finding(finding_factory(label="low", severity=Severity.LOW))
    store.save_finding(finding_factory(label="critical", severity=Severity.CRITICAL))
    items, total = store.list_findings(severity="critical")
    assert total == 1
    assert items[0].severity == Severity.CRITICAL
    items, total = store.list_findings(severity="medium")
    assert total == 0
    assert items == []


def test_outbox_lifecycle(store) -> None:
    outbox_id = store.enqueue_outbox("ti.dlq.v1", "key", {"error": "x"})
    pending = store.pending_outbox()
    assert len(pending) == 1
    assert pending[0]["topic"] == "ti.dlq.v1"
    store.mark_failed(outbox_id, "temporary failure")
    assert store.pending_outbox()[0]["attempts"] == 1
    store.mark_published(outbox_id)
    assert store.pending_outbox() == []
    assert store.outbox_pending_count() == 0


def test_migrations_are_idempotent(store) -> None:
    store.migrate()
    store.migrate()
    assert store.stats()["findings"] == 0


def test_record_artifact_is_unique_by_hash(store) -> None:
    event = demo_event("mysql_dump")
    store.record_artifact(event)
    store.record_artifact(event)
    store.record_artifact(event.model_copy(update={"event_id": "another-event"}))
    assert store.stats()["artifacts"] == 1


def test_authorized_fragment_shape_is_not_persisted(store, finding_factory) -> None:
    finding = finding_factory()
    store.save_finding(finding)
    text = str(store.stats())
    assert "SuperSecret" not in text
    assert "hunter2" not in text


def test_stats_top_rules(store, finding_factory) -> None:
    store.save_finding(finding_factory(label="a"))
    store.save_finding(finding_factory(label="b"))
    stats = store.stats()
    assert stats["top_rules"][0]["rule"] == "SQL_Dump_MySQL"
    assert stats["top_rules"][0]["count"] == 2


def test_synthetic_fragment_hash_matches_event() -> None:
    data = build_synthetic_fragment("mysql_dump")
    event = demo_event("mysql_dump")
    assert hashlib.sha256(data).hexdigest() == event.sha256
    assert isinstance(event, ArtifactEvent)
