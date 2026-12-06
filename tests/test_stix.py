from __future__ import annotations

import json

from voron.pipeline.stix import (
    TLP_IDS,
    finding_to_stix_object,
    findings_to_stix_bundle,
    tlp_marking_definition,
)


def test_stix_indicator_and_marking(analyzer) -> None:
    finding = analyzer.process_demo("mysql_dump").finding
    assert finding is not None
    indicator = finding_to_stix_object(finding)
    assert indicator["type"] == "indicator"
    assert indicator["spec_version"] == "2.1"
    assert indicator["pattern"] == f"[file:hashes.'SHA-256' = '{finding.artifact_sha256}']"
    assert indicator["object_marking_refs"] == [TLP_IDS["amber"]]
    assert indicator["x_voron_finding_id"] == finding.finding_id
    assert len(indicator["x_voron_evidence"]) <= 5
    assert "DemoPass" not in json.dumps(indicator)


def test_bundle_is_deterministic(analyzer) -> None:
    finding = analyzer.process_demo("config_leak").finding
    assert finding is not None
    first = findings_to_stix_bundle([finding])
    second = findings_to_stix_bundle([finding])
    assert first["id"] == second["id"]
    assert first == second
    types = [item["type"] for item in first["objects"]]
    assert types.count("indicator") == 1
    assert types.count("marking-definition") == 1


def test_empty_bundle_is_valid() -> None:
    bundle = findings_to_stix_bundle([])
    assert bundle["type"] == "bundle"
    assert bundle["objects"] == []
    assert bundle["spec_version"] == "2.1"


def test_tlp_mapping() -> None:
    assert tlp_marking_definition("TLP:RED")["definition"] == {"tlp": "red"}
    assert tlp_marking_definition("TLP:AMBER")["id"] == TLP_IDS["amber"]
    # Unknown TLP defaults to AMBER instead of emitting an invalid marking.
    assert tlp_marking_definition("TLP:WEIRD")["definition"] == {"tlp": "amber"}
