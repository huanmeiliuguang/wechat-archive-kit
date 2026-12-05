PRAGMA foreign_keys = ON;

CREATE TABLE sources (
    source_id INTEGER PRIMARY KEY,
    source_key TEXT NOT NULL UNIQUE,
    source_kind TEXT NOT NULL,
    account_locator_hash TEXT NOT NULL
);

CREATE TABLE snapshots (
    snapshot_id TEXT PRIMARY KEY,
    source_id INTEGER NOT NULL REFERENCES sources(source_id),
    manifest_sha256 TEXT NOT NULL,
    captured_at TEXT NOT NULL
);

CREATE TABLE import_runs (
    run_id TEXT PRIMARY KEY,
    snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id),
    parser_version TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('running', 'complete', 'partial', 'failed')),
    started_at TEXT NOT NULL,
    completed_at TEXT,
    item_count INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE conversations (
    conversation_id INTEGER PRIMARY KEY,
    source_id INTEGER NOT NULL REFERENCES sources(source_id),
    source_conversation_id TEXT NOT NULL,
    conversation_kind TEXT NOT NULL,
    UNIQUE (source_id, source_conversation_id)
);

CREATE TABLE messages (
    message_id INTEGER PRIMARY KEY,
    source_id INTEGER NOT NULL REFERENCES sources(source_id),
    source_conversation_id TEXT NOT NULL,
    source_message_id TEXT NOT NULL,
    identity_sha256 TEXT NOT NULL,
    UNIQUE (source_id, source_conversation_id, source_message_id),
    UNIQUE (identity_sha256)
);

CREATE TABLE message_revisions (
    revision_id INTEGER PRIMARY KEY,
    message_id INTEGER NOT NULL REFERENCES messages(message_id),
    revision_index INTEGER NOT NULL,
    payload_sha256 TEXT NOT NULL,
    message_type TEXT NOT NULL,
    body_text TEXT,
    parser_version TEXT NOT NULL,
    UNIQUE (message_id, revision_index),
    UNIQUE (message_id, payload_sha256)
);

CREATE TABLE message_observations (
    observation_id INTEGER PRIMARY KEY,
    snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id),
    revision_id INTEGER NOT NULL REFERENCES message_revisions(revision_id),
    source_locator TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    UNIQUE (snapshot_id, revision_id, source_locator)
);

CREATE TABLE opaque_objects (
    opaque_id INTEGER PRIMARY KEY,
    revision_id INTEGER NOT NULL REFERENCES message_revisions(revision_id),
    source_locator TEXT NOT NULL,
    type_fingerprint TEXT NOT NULL,
    object_sha256 TEXT NOT NULL,
    object_size INTEGER NOT NULL,
    parser_version TEXT NOT NULL,
    UNIQUE (revision_id, source_locator, object_sha256)
);

CREATE TABLE import_items (
    run_id TEXT NOT NULL REFERENCES import_runs(run_id),
    source_locator TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('normalized', 'opaque', 'failed')),
    error_code TEXT,
    PRIMARY KEY (run_id, source_locator)
);

CREATE TABLE checkpoints (
    source_id INTEGER NOT NULL REFERENCES sources(source_id),
    stream_key TEXT NOT NULL,
    cursor_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (source_id, stream_key)
);
