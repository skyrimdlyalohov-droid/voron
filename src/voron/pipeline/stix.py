"""STIX 2.1 export.

Only masked evidence is exported. The indicator pattern is the artifact
SHA-256, which is metadata rather than stolen content.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from ..models import Finding

NAMESPACE = uuid.UUID("7f1f8f2a-4a9c-5e6b-9a1d-2c3b4a5d6e7f")

# OASIS-published TLP 1.0/2.0 marking definition identifiers.
TLP_IDS = {
    "clear": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "white": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "green": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "amber": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "red": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}


def _stix_time(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _tlp_label(tlp: str) -> str:
    label = tlp.split(":", 1)[-1].strip().lower()
    return label if label in TLP_IDS else "amber"


def tlp_marking_definition(tlp: str) -> dict[str, Any]:
    label = _tlp_label(tlp)
    return {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": TLP_IDS[label],
        "created": "2017-01-20T00:00:00.000Z",
        "definition_type": "tlp",
        "name": f"TLP:{label.upper()}",
        "definition": {"tlp": label},
    }


def finding_to_stix_object(finding: Finding) -> dict[str, Any]:
    label = _tlp_label(finding.tlp)
    created = _stix_time(finding.created_at)
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": f"indicator--{uuid.uuid5(NAMESPACE, finding.finding_id)}",
        "created": created,
        "modified": created,
        "name": finding.title,
        "description": (
            "Metadata-only leak fingerprint. No stolen content or raw PII is "
            "included; evidence lines are masked and capped."
        ),
        "indicator_types": ["anomalous-activity"],
        "pattern": f"[file:hashes.'SHA-256' = '{finding.artifact_sha256}']",
        "pattern_type": "stix",
        "valid_from": _stix_time(finding.retrieved_at),
        "confidence": max(0, min(100, round(finding.confidence * 100))),
        "labels": finding.data_types or ["leak-fingerprint"],
        "object_marking_refs": [TLP_IDS[label]],
        "external_references": [
            {
                "source_name": "voron",
                "external_id": finding.finding_id,
            }
        ],
        "x_voron_finding_id": finding.finding_id,
        "x_voron_severity": finding.severity.value,
        "x_voron_source": finding.source,
        "x_voron_artifact_url": finding.url,
        "x_voron_evidence": finding.evidence[:5],
        "x_voron_yara_rules": [hit.rule for hit in finding.yara_hits],
    }


def findings_to_stix_bundle(findings: list[Finding]) -> dict[str, Any]:
    objects: dict[str, dict[str, Any]] = {}
    for finding in findings:
        indicator = finding_to_stix_object(finding)
        objects[indicator["id"]] = indicator
        marking = tlp_marking_definition(finding.tlp)
        objects[marking["id"]] = marking
    ordered = [objects[key] for key in sorted(objects)]
    seed = "|".join(item["id"] for item in ordered)
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(NAMESPACE, seed)}",
        "spec_version": "2.1",
        "objects": ordered,
    }
