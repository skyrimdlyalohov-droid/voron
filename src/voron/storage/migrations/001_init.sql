-- 001_init.sql — core metadata schema.
-- Raw fragments and raw PII are never stored here.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    applied_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS artifacts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id        TEXT NOT NULL UNIQUE,
    sha256          TEXT NOT NULL UNIQUE,
    source          TEXT NOT NULL,
    url             TEXT NOT NULL,
    retrieved_at    TEXT NOT NULL,
    kind            TEXT NOT NULL,
    size            INTEGER NOT NULL DEFAULT 0,
    tlp             TEXT NOT NULL,
    fragment_ref    TEXT,
    metadata_json   TEXT NOT NULL DEFAULT '{}',
    created_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_artifacts_source ON artifacts(source);
CREATE INDEX IF NOT EXISTS idx_artifacts_retrieved ON artifacts(retrieved_at);

CREATE TABLE IF NOT EXISTS findings (
    finding_id          TEXT PRIMARY KEY,
    artifact_sha256     TEXT NOT NULL,
    title               TEXT NOT NULL,
    source              TEXT NOT NULL,
    url                 TEXT NOT NULL,
    retrieved_at        TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    severity            TEXT NOT NULL,
    confidence          REAL NOT NULL,
    tlp                 TEXT NOT NULL,
    evidence_json       TEXT NOT NULL DEFAULT '[]',
    yara_hits_json      TEXT NOT NULL DEFAULT '[]',
    target_entities_json TEXT NOT NULL DEFAULT '[]',
    data_types_json     TEXT NOT NULL DEFAULT '[]',
    notes_json          TEXT NOT NULL DEFAULT '[]',
    FOREIGN KEY (artifact_sha256) REFERENCES artifacts(sha256)
);

CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_created ON findings(created_at);
CREATE INDEX IF NOT EXISTS idx_findings_sha ON findings(artifact_sha256);

-- Normalized YARA hits make rule-level statistics and dashboards cheap.
CREATE TABLE IF NOT EXISTS finding_yara_hits (
    finding_id      TEXT NOT NULL,
    rule            TEXT NOT NULL,
    severity        TEXT NOT NULL,
    tags_json       TEXT NOT NULL DEFAULT '[]',
    string_ids_json TEXT NOT NULL DEFAULT '[]',
    offsets_json    TEXT NOT NULL DEFAULT '[]',
    meta_json       TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (finding_id, rule),
    FOREIGN KEY (finding_id) REFERENCES findings(finding_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_yara_rule ON finding_yara_hits(rule);

-- Transactional outbox: findings are persisted and queued for Kafka atomically.
CREATE TABLE IF NOT EXISTS outbox (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    topic           TEXT NOT NULL,
    key             TEXT,
    payload_json    TEXT NOT NULL,
    headers_json    TEXT NOT NULL DEFAULT '{}',
    created_at      TEXT NOT NULL,
    published_at    TEXT,
    attempts        INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT
);

CREATE INDEX IF NOT EXISTS idx_outbox_pending ON outbox(published_at, id);
