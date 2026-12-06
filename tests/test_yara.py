from __future__ import annotations

import pytest

from voron.detection.synthetic import build_synthetic_fragment
from voron.detection.yara_scanner import YaraScanner
from voron.errors import RuleCompilationError


def test_mysql_dump_hits_structural_rules(scanner: YaraScanner) -> None:
    hits = scanner.scan(build_synthetic_fragment("mysql_dump"))
    rules = {hit.rule for hit in hits}
    assert "SQL_Dump_MySQL" in rules
    assert "SQL_Dump_Generic" in rules


def test_hits_are_metadata_only(scanner: YaraScanner) -> None:
    hits = scanner.scan(build_synthetic_fragment("credential_pairs"))
    assert hits
    for hit in hits:
        assert "matched_data" not in hit.model_dump()
        assert "matched_bytes" not in hit.model_dump()
        assert all(offset >= 0 for offset in hit.offsets)
        assert all(identifier.startswith("$") for identifier in hit.string_ids)


def test_credential_pairs_hit(scanner: YaraScanner) -> None:
    rules = {hit.rule for hit in scanner.scan(build_synthetic_fragment("credential_pairs"))}
    assert "Credential_Pair_Email_Secret" in rules


def test_config_leak_hit(scanner: YaraScanner) -> None:
    rules = {hit.rule for hit in scanner.scan(build_synthetic_fragment("config_leak"))}
    assert "DB_Config_Secrets" in rules


def test_safe_text_has_no_hits(scanner: YaraScanner) -> None:
    assert scanner.scan(build_synthetic_fragment("safe_text")) == []


def test_missing_rules_directory_raises(tmp_path) -> None:
    with pytest.raises(RuleCompilationError):
        YaraScanner(tmp_path / "missing")


def test_empty_rules_directory_raises(tmp_path) -> None:
    empty = tmp_path / "rules"
    empty.mkdir()
    with pytest.raises(RuleCompilationError):
        YaraScanner(empty)
