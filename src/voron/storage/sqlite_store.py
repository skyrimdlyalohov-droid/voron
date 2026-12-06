"""SQLite persistence layer.

Design notes
------------
* One connection per operation with WAL + busy_timeout keeps the store usable
  from FastAPI worker threads and from the analyzer process.
* Findings and their Kafka outbox row are written in one ``BEGIN IMMEDIATE``
  transaction, so a committed finding is never lost from the event stream.
* FTS5 is optional. If the SQLite build lacks it, search falls back to LIKE.
"""
from __future__ import annotations

import fcntl
import json
import logging
import re
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..models import ArtifactEvent, Finding

log = logging.getLogger(__name__)

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
JSON_COLUMNS = (
    ("evidence_json", "evidence"),
    ("yara_hits_json", "yara_hits"),
    ("target_entities_json", "target_entities"),
    ("data_types_json", "data_types"),
    ("notes_json", "notes"),
)
_SEARCH_TOKEN_RE = re.compile(r"[0-9A-Za-z_.@\-]{2,64}")


def utcnow_iso() -> str:
    return datetime.now(UTC).isoformat()


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)


def _load(value: str) -> Any:
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return []


class SQLiteStore:
    def __init__(
        self,
        path: Path | str,
        busy_timeout_ms: int = 5000,
        enable_fts: bool = True,
    ) -> None:
        self.path = Path(path)
        self.busy_timeout_ms = busy_timeout_ms
        self.enable_fts = enable_fts
        self.fts_enabled = False
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.migrate()

    # ------------------------------------------------------------------ infra
    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(
            self.path,
            timeout=self.busy_timeout_ms / 1000.0,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
        try:
            yield conn
        finally:
            conn.close()

    def migrate(self) -> None:
        """Apply migrations under an advisory lock.

        Two pods may share the ReadWriteOnce volume. The lock file serializes
        them on the same node; SQLite on a network filesystem is unsupported.
        """
        lock_path = self.path.with_name(self.path.name + ".migrate.lock")
        lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with lock_path.open("a+") as lock_file:
            if fcntl is not None:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                self._migrate_locked()
            finally:
                if fcntl is not None:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def _migrate_locked(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
            )
            applied = {
                row["version"]
                for row in conn.execute("SELECT version FROM schema_migrations")
            }
            for migration in sorted(MIGRATIONS_DIR.glob("*.sql")):
                try:
                    version = int(migration.stem.split("_", 1)[0])
                except ValueError:  # pragma: no cover - bad filename is a deploy bug
                    continue
                if version in applied:
                    continue
                conn.executescript(migration.read_text(encoding="utf-8"))
                conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version, applied_at) "
                    "VALUES (?, ?)",
                    (version, utcnow_iso()),
                )
                log.info("sqlite_migration_applied", extra={"version": version})
            self._setup_fts(conn)

    def _setup_fts(self, conn: sqlite3.Connection) -> None:
        if not self.enable_fts:
            self.fts_enabled = False
            return
        try:
            conn.execute(
                "CREATE VIRTUAL TABLE IF NOT EXISTS findings_fts USING fts5("
                "finding_id UNINDEXED, title, source, data_types, notes)"
            )
            self.fts_enabled = True
        except sqlite3.OperationalError as exc:
            log.warning("sqlite_fts5_unavailable fallback=like error=%s", exc)
            self.fts_enabled = False
            return
        conn.execute(
            "INSERT INTO findings_fts(finding_id, title, source, data_types, notes) "
            "SELECT f.finding_id, f.title, f.source, f.data_types_json, f.notes_json "
            "FROM findings f LEFT JOIN findings_fts t ON t.finding_id = f.finding_id "
            "WHERE t.finding_id IS NULL"
        )

    # --------------------------------------------------------------- artifacts
    def record_artifact(self, event: ArtifactEvent) -> None:
        with self._connect() as conn:
            self._insert_artifact(conn, event)

    @staticmethod
    def _insert_artifact(conn: sqlite3.Connection, event: ArtifactEvent) -> None:
        conn.execute(
            "INSERT OR IGNORE INTO artifacts("
            "event_id, sha256, source, url, retrieved_at, kind, size, tlp, "
            "fragment_ref, metadata_json, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                event.event_id,
                event.sha256,
                event.source,
                event.url,
                event.retrieved_at.isoformat(),
                event.kind,
                event.size,
                event.tlp,
                event.fragment_ref,
                _dumps(event.metadata),
                utcnow_iso(),
            ),
        )

    # ---------------------------------------------------------------- findings
    def save_finding(
        self,
        finding: Finding,
        event: ArtifactEvent | None = None,
        outbox_topic: str | None = None,
        outbox_key: str | None = None,
        outbox_payload: dict[str, Any] | None = None,
        outbox_headers: dict[str, str] | None = None,
    ) -> bool:
        """Persist a finding. Returns True when it was newly inserted.

        The artifact row, finding, normalized YARA hits and outbox row commit
        together. Re-processing the same event is a no-op.
        """
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                if event is not None:
                    self._insert_artifact(conn, event)
                else:
                    conn.execute(
                        "INSERT OR IGNORE INTO artifacts("
                        "event_id, sha256, source, url, retrieved_at, kind, size, tlp, "
                        "fragment_ref, metadata_json, created_at) "
                        "VALUES (?, ?, ?, ?, ?, 'imported', 0, ?, NULL, '{}', ?)",
                        (
                            f"import:{finding.finding_id}",
                            finding.artifact_sha256,
                            finding.source,
                            finding.url,
                            finding.retrieved_at.isoformat(),
                            finding.tlp,
                            utcnow_iso(),
                        ),
                    )
                cursor = conn.execute(
                    "INSERT INTO findings("
                    "finding_id, artifact_sha256, title, source, url, retrieved_at, "
                    "created_at, severity, confidence, tlp, evidence_json, "
                    "yara_hits_json, target_entities_json, data_types_json, notes_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(finding_id) DO NOTHING",
                    (
                        finding.finding_id,
                        finding.artifact_sha256,
                        finding.title,
                        finding.source,
                        finding.url,
                        finding.retrieved_at.isoformat(),
                        finding.created_at.isoformat(),
                        finding.severity.value,
                        finding.confidence,
                        finding.tlp,
                        _dumps(finding.evidence),
                        _dumps([hit.model_dump(mode="json") for hit in finding.yara_hits]),
                        _dumps(finding.target_entities),
                        _dumps(finding.data_types),
                        _dumps(finding.notes),
                    ),
                )
                created = cursor.rowcount == 1
                if created:
                    for hit in finding.yara_hits:
                        conn.execute(
                            "INSERT OR REPLACE INTO finding_yara_hits("
                            "finding_id, rule, severity, tags_json, string_ids_json, "
                            "offsets_json, meta_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (
                                finding.finding_id,
                                hit.rule,
                                hit.severity.value,
                                _dumps(hit.tags),
                                _dumps(hit.string_ids),
                                _dumps(hit.offsets),
                                _dumps(hit.meta),
                            ),
                        )
                    if self.fts_enabled:
                        conn.execute(
                            "INSERT INTO findings_fts("
                            "finding_id, title, source, data_types, notes) "
                            "VALUES (?, ?, ?, ?, ?)",
                            (
                                finding.finding_id,
                                finding.title,
                                finding.source,
                                " ".join(finding.data_types),
                                " ".join(finding.notes),
                            ),
                        )
                    if outbox_topic and outbox_payload is not None:
                        self._insert_outbox(
                            conn,
                            topic=outbox_topic,
                            key=outbox_key or finding.finding_id,
                            payload=outbox_payload,
                            headers=outbox_headers,
                        )
                conn.execute("COMMIT")
                return created
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def get_finding(self, finding_id: str) -> Finding | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM findings WHERE finding_id = ?", (finding_id,)
            ).fetchone()
        return _row_to_finding(row) if row else None

    def list_findings(
        self,
        severity: str | None = None,
        query: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[Finding], int]:
        where: list[str] = []
        params: list[Any] = []
        if severity:
            where.append("severity = ?")
            params.append(severity)
        if query and query.strip():
            if self.fts_enabled:
                tokens = _SEARCH_TOKEN_RE.findall(query)
                if tokens:
                    fts_query = " AND ".join(f'"{token}"' for token in tokens[:8])
                    where.append(
                        "finding_id IN ("
                        "SELECT finding_id FROM findings_fts "
                        "WHERE findings_fts MATCH ?)"
                    )
                    params.append(fts_query)
                else:
                    where.append("0 = 1")
            else:
                pattern = f"%{query.strip()}%"
                where.append(
                    "(title LIKE ? OR source LIKE ? OR data_types_json LIKE ? "
                    "OR notes_json LIKE ?)"
                )
                params.extend([pattern, pattern, pattern, pattern])
        clause = f"WHERE {' AND '.join(where)}" if where else ""
        with self._connect() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) AS n FROM findings {clause}", params
            ).fetchone()["n"]
            rows = conn.execute(
                f"SELECT * FROM findings {clause} "
                "ORDER BY created_at DESC, finding_id LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        return [_row_to_finding(row) for row in rows], int(total)

    # ------------------------------------------------------------------ outbox
    @staticmethod
    def _insert_outbox(
        conn: sqlite3.Connection,
        topic: str,
        key: str | None,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> int:
        cursor = conn.execute(
            "INSERT INTO outbox(topic, key, payload_json, headers_json, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (topic, key, _dumps(payload), _dumps(headers or {}), utcnow_iso()),
        )
        return int(cursor.lastrowid or 0)

    def enqueue_outbox(
        self,
        topic: str,
        key: str | None,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> int:
        with self._connect() as conn:
            return self._insert_outbox(conn, topic, key, payload, headers)

    def pending_outbox(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM outbox WHERE published_at IS NULL "
                "ORDER BY id LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "id": row["id"],
                "topic": row["topic"],
                "key": row["key"],
                "payload": json.loads(row["payload_json"]),
                "headers": json.loads(row["headers_json"] or "{}"),
                "attempts": row["attempts"],
            }
            for row in rows
        ]

    def mark_published(self, outbox_id: int) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE outbox SET published_at = ?, last_error = NULL WHERE id = ?",
                (utcnow_iso(), outbox_id),
            )

    def mark_failed(self, outbox_id: int, error: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE outbox SET attempts = attempts + 1, last_error = ? WHERE id = ?",
                (error[:1000], outbox_id),
            )

    def outbox_pending_count(self) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM outbox WHERE published_at IS NULL"
            ).fetchone()
        return int(row["n"])

    # ------------------------------------------------------------------- stats
    def stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) AS n FROM findings").fetchone()["n"]
            artifacts = conn.execute("SELECT COUNT(*) AS n FROM artifacts").fetchone()["n"]
            by_severity = {
                row["severity"]: row["n"]
                for row in conn.execute(
                    "SELECT severity, COUNT(*) AS n FROM findings GROUP BY severity"
                )
            }
            top_rules = [
                {"rule": row["rule"], "count": row["n"]}
                for row in conn.execute(
                    "SELECT rule, COUNT(*) AS n FROM finding_yara_hits "
                    "GROUP BY rule ORDER BY n DESC, rule LIMIT 10"
                )
            ]
            pending = conn.execute(
                "SELECT COUNT(*) AS n FROM outbox WHERE published_at IS NULL"
            ).fetchone()["n"]
        all_severities = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        all_severities.update({key: int(value) for key, value in by_severity.items()})
        return {
            "findings": int(total),
            "artifacts": int(artifacts),
            "by_severity": all_severities,
            "top_rules": top_rules,
            "outbox_pending": int(pending),
            "fts_enabled": self.fts_enabled,
            "database": str(self.path),
        }


def _row_to_finding(row: sqlite3.Row) -> Finding:
    payload: dict[str, Any] = {
        "finding_id": row["finding_id"],
        "artifact_sha256": row["artifact_sha256"],
        "title": row["title"],
        "source": row["source"],
        "url": row["url"],
        "retrieved_at": row["retrieved_at"],
        "created_at": row["created_at"],
        "severity": row["severity"],
        "confidence": row["confidence"],
        "tlp": row["tlp"],
    }
    for column, field in JSON_COLUMNS:
        payload[field] = _load(row[column])
    return Finding.model_validate(payload)
