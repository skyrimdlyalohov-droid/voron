"""Domain models and event envelopes."""
from __future__ import annotations

import hashlib
import re
import uuid
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .security.sanitizer import sanitize_sample

SHA256_RE = r"^[a-f0-9]{64}$"


def utcnow() -> datetime:
    return datetime.now(UTC)


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}
ORDER_SEVERITY: dict[int, Severity] = {rank: sev for sev, rank in SEVERITY_ORDER.items()}


def max_severity(values: list[Severity]) -> Severity:
    if not values:
        return Severity.LOW
    return ORDER_SEVERITY[max(SEVERITY_ORDER[value] for value in values)]


def make_finding_id(artifact_sha256: str, rules: list[str]) -> str:
    seed = f"{artifact_sha256}:{'|'.join(sorted(set(rules)))}"
    return "fnd_" + hashlib.sha256(seed.encode()).hexdigest()[:32]


class YaraHit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule: str = Field(min_length=1, max_length=200)
    tags: list[str] = Field(default_factory=list)
    severity: Severity = Severity.MEDIUM
    string_ids: list[str] = Field(default_factory=list)
    offsets: list[int] = Field(default_factory=list)
    meta: dict[str, Any] = Field(default_factory=dict)


class ArtifactEvent(BaseModel):
    """Metadata-only artifact event.

    Raw fragments are intentionally absent. ``fragment_ref`` is a path or ID
    resolved by the analyzer from an authorized local location.
    """

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    event_type: Literal["ti.artifact.discovered.v1"] = "ti.artifact.discovered.v1"
    source: str = Field(min_length=1, max_length=200)
    url: str = Field(min_length=1, max_length=2000)
    retrieved_at: datetime
    kind: str = Field(default="metadata", min_length=1, max_length=64)
    sha256: str = Field(pattern=SHA256_RE)
    size: int = Field(default=0, ge=0)
    tlp: str = Field(default="TLP:AMBER", max_length=32)
    metadata: dict[str, Any] = Field(default_factory=dict)
    fragment_ref: str | None = Field(default=None, max_length=1024)

    @field_validator("retrieved_at")
    @classmethod
    def _aware_datetime(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value

    @field_validator("sha256", mode="before")
    @classmethod
    def _lower_sha(cls, value: object) -> object:
        if isinstance(value, str):
            value = value.lower()
            if not re.fullmatch(SHA256_RE, value):
                raise ValueError("sha256 must be 64 lowercase hex characters")
        return value


class CloudEvent(BaseModel):
    """Minimal CloudEvents 1.0 JSON envelope."""

    model_config = ConfigDict(extra="forbid")

    specversion: Literal["1.0"] = "1.0"
    id: str = Field(min_length=1)
    source: str = Field(min_length=1)
    type: str = Field(min_length=1)
    time: datetime
    datacontenttype: str = "application/json"
    subject: str | None = None
    data: dict[str, Any]


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(pattern=r"^fnd_[a-f0-9]{32}$")
    artifact_sha256: str = Field(pattern=SHA256_RE)
    title: str = Field(min_length=1, max_length=300)
    source: str = Field(min_length=1, max_length=200)
    url: str = Field(min_length=1, max_length=2000)
    retrieved_at: datetime
    created_at: datetime = Field(default_factory=utcnow)
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    tlp: str = Field(default="TLP:AMBER", max_length=32)
    evidence: list[str] = Field(default_factory=list)
    yara_hits: list[YaraHit] = Field(default_factory=list)
    target_entities: list[str] = Field(default_factory=list)
    data_types: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)

    @field_validator("evidence")
    @classmethod
    def _mask_and_cap_evidence(cls, value: list[str]) -> list[str]:
        """Enforce the masking invariant at the model boundary."""
        masked: list[str] = []
        for line in value:
            if not str(line).strip():
                continue
            masked.append(sanitize_sample(str(line))[:500])
            if len(masked) >= 5:
                break
        return masked

    @field_validator("retrieved_at", "created_at")
    @classmethod
    def _aware_datetime(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value


def artifact_to_cloudevent(event: ArtifactEvent) -> CloudEvent:
    return CloudEvent(
        id=event.event_id,
        source=f"voron/{event.source}",
        type=event.event_type,
        time=event.retrieved_at,
        subject=event.sha256,
        data=event.model_dump(mode="json"),
    )


def finding_to_cloudevent(finding: Finding) -> CloudEvent:
    return CloudEvent(
        id=finding.finding_id,
        source="voron/analyzer",
        type="ti.finding.created.v1",
        time=finding.created_at,
        subject=finding.artifact_sha256,
        data=finding.model_dump(mode="json"),
    )
