from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from voron.config import Settings
from voron.detection.yara_scanner import YaraScanner
from voron.models import Finding, Severity, YaraHit, make_finding_id, utcnow
from voron.pipeline.analyzer import AnalyzerService
from voron.storage.sqlite_store import SQLiteStore


@pytest.fixture(scope="session")
def rules_dir() -> Path:
    return ROOT / "rules"


@pytest.fixture(scope="session")
def scanner(rules_dir: Path) -> YaraScanner:
    return YaraScanner(rules_dir)


@pytest.fixture
def settings(tmp_path: Path, rules_dir: Path) -> Settings:
    authorized = tmp_path / "authorized"
    authorized.mkdir()
    return Settings(
        database_path=tmp_path / "data" / "voron.db",
        rules_dir=rules_dir,
        authorized_input_dir=authorized,
        demo_mode=True,
        max_fragment_bytes=1024 * 1024,
    )


@pytest.fixture
def store(settings: Settings) -> SQLiteStore:
    return SQLiteStore(settings.database_path)


@pytest.fixture
def analyzer(settings: Settings, store: SQLiteStore, scanner: YaraScanner) -> AnalyzerService:
    return AnalyzerService(settings, store, scanner)


@pytest.fixture
def finding_factory():
    def make(
        label: str = "one",
        severity: Severity = Severity.HIGH,
        rule: str = "SQL_Dump_MySQL",
        title: str = "MySQL dump leak",
        source: str = "unit-test",
    ) -> Finding:
        artifact_sha = hashlib.sha256(label.encode()).hexdigest()
        return Finding(
            finding_id=make_finding_id(artifact_sha, [rule]),
            artifact_sha256=artifact_sha,
            title=title,
            source=source,
            url="https://example.com/advisory",
            retrieved_at=utcnow(),
            severity=severity,
            confidence=0.8,
            tlp="TLP:AMBER",
            evidence=["DB_PASSWORD=[REDACTED_HASH]"],
            yara_hits=[
                YaraHit(
                    rule=rule,
                    tags=["sql dump"],
                    severity=severity,
                    string_ids=["$mysql"],
                    offsets=[4, 64],
                    meta={"description": title},
                )
            ],
            data_types=["sql dump"],
            notes=["metadata-only", "matched-bytes-discarded"],
        )

    return make
