from __future__ import annotations

from datetime import datetime

import pytest
from pydantic import ValidationError

from voron.models import (
    ArtifactEvent,
    Finding,
    Severity,
    artifact_to_cloudevent,
    make_finding_id,
)


def _event(**overrides) -> ArtifactEvent:
    payload = {
        "source": "unit-test",
        "url": "https://example.com/notice",
        "retrieved_at": datetime(2026, 12, 6, 12, 0, 0),
        "sha256": "a" * 64,
    }
    payload.update(overrides)
    return ArtifactEvent(**payload)


def test_finding_id_is_deterministic_and_order_independent() -> None:
    first = make_finding_id("a" * 64, ["Rule_B", "Rule_A"])
    second = make_finding_id("a" * 64, ["Rule_A", "Rule_B"])
    third = make_finding_id("b" * 64, ["Rule_A", "Rule_B"])
    assert first == second
    assert first != third
    assert first.startswith("fnd_")
    assert len(first) == 36


def test_naive_datetime_is_coerced_to_utc() -> None:
    event = _event()
    assert event.retrieved_at.tzinfo is not None


def test_sha256_is_lowercased_and_validated() -> None:
    assert _event(sha256="A" * 64).sha256 == "a" * 64
    with pytest.raises(ValidationError):
        _event(sha256="not-a-hash")


def test_finding_masks_and_caps_evidence_at_model_boundary() -> None:
    finding = Finding(
        finding_id=make_finding_id("a" * 64, ["R"]),
        artifact_sha256="a" * 64,
        title="Test finding",
        source="unit-test",
        url="https://example.com/x",
        retrieved_at=datetime(2026, 12, 6, 12, 0, 0),
        severity=Severity.HIGH,
        confidence=0.9,
        evidence=[
            "alice@example.com:hunter2",
            "DB_PASSWORD=SuperSecret",
            "line3",
            "line4",
            "line5",
            "line6",
        ],
    )
    assert len(finding.evidence) == 5
    joined = "\n".join(finding.evidence)
    assert "hunter2" not in joined
    assert "SuperSecret" not in joined
    assert "a***@example.com" in joined


def test_artifact_cloudevent_envelope() -> None:
    event = _event()
    envelope = artifact_to_cloudevent(event)
    assert envelope.specversion == "1.0"
    assert envelope.type == "ti.artifact.discovered.v1"
    assert envelope.subject == event.sha256
    assert envelope.data["event_id"] == event.event_id
    assert "fragment" not in envelope.data or envelope.data.get("fragment_ref") is None
