"""Configuration for the leak intelligence platform.

Secrets and endpoints come from environment variables. The defaults are safe
for a local demo and never point at third-party data.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RULES_DIR = PROJECT_ROOT / "rules"
DEFAULT_DB = PROJECT_ROOT / "data" / "voron.db"


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    value = os.getenv(name)
    if value is None:
        return default
    try:
        return int(value)
    except ValueError:
        return default


def _env_path(name: str, default: Path | None) -> Path | None:
    value = os.getenv(name)
    if value is None or not value.strip():
        return default
    return Path(value).expanduser()


@dataclass(frozen=True)
class Settings:
    app_env: str = "dev"
    log_level: str = "INFO"
    kafka_bootstrap_servers: str = "localhost:9094"
    kafka_topic_artifacts: str = "ti.artifacts.v1"
    kafka_topic_findings: str = "ti.findings.v1"
    kafka_topic_dlq: str = "ti.dlq.v1"
    kafka_group_id: str = "voron-analyzer"
    kafka_client_id: str = "voron"
    database_path: Path = DEFAULT_DB
    rules_dir: Path = DEFAULT_RULES_DIR
    max_fragment_bytes: int = 5 * 1024 * 1024
    max_evidence_lines: int = 5
    tlp: str = "TLP:AMBER"
    authorized_input_dir: Path | None = None
    demo_mode: bool = True
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    analyzer_metrics_port: int = 0

    def ensure_dirs(self) -> None:
        self.database_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.database_path.parent, 0o700)
        except OSError:
            pass

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            app_env=os.getenv("APP_ENV", "dev"),
            log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
            kafka_bootstrap_servers=os.getenv(
                "KAFKA_BOOTSTRAP_SERVERS", "localhost:9094"
            ),
            kafka_topic_artifacts=os.getenv(
                "KAFKA_TOPIC_ARTIFACTS", "ti.artifacts.v1"
            ),
            kafka_topic_findings=os.getenv(
                "KAFKA_TOPIC_FINDINGS", "ti.findings.v1"
            ),
            kafka_topic_dlq=os.getenv("KAFKA_TOPIC_DLQ", "ti.dlq.v1"),
            kafka_group_id=os.getenv("KAFKA_GROUP_ID", "voron-analyzer"),
            kafka_client_id=os.getenv("KAFKA_CLIENT_ID", "voron"),
            database_path=_env_path("DATABASE_PATH", DEFAULT_DB) or DEFAULT_DB,
            rules_dir=_env_path("RULES_DIR", DEFAULT_RULES_DIR) or DEFAULT_RULES_DIR,
            max_fragment_bytes=_env_int("MAX_FRAGMENT_BYTES", 5 * 1024 * 1024),
            max_evidence_lines=_env_int("MAX_EVIDENCE_LINES", 5),
            tlp=os.getenv("TLP", "TLP:AMBER"),
            authorized_input_dir=_env_path("AUTHORIZED_INPUT_DIR", None),
            demo_mode=_env_bool("DEMO_MODE", True),
            api_host=os.getenv("API_HOST", "0.0.0.0"),
            api_port=_env_int("API_PORT", 8000),
            analyzer_metrics_port=_env_int("ANALYZER_METRICS_PORT", 0),
        )
