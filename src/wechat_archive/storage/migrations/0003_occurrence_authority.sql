ALTER TABLE import_runs
ADD COLUMN production_contract_id TEXT;

ALTER TABLE import_runs
ADD COLUMN excluded_count INTEGER NOT NULL DEFAULT 0;

ALTER TABLE import_runs
ADD COLUMN missing_count INTEGER NOT NULL DEFAULT 0;

ALTER TABLE import_runs
ADD COLUMN failed_count INTEGER NOT NULL DEFAULT 0;

ALTER TABLE import_runs
ADD COLUMN checkpoint_kind TEXT;

ALTER TABLE import_runs
ADD COLUMN cursor_json TEXT;

CREATE TABLE production_source_contracts (
    production_contract_id TEXT PRIMARY KEY,
    manifest_sha256 TEXT NOT NULL,
    contract_version TEXT NOT NULL,
    code_commit TEXT NOT NULL,
    snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id),
    materialization_id TEXT NOT NULL
        REFERENCES materializations(materialization_id),
    imported_at TEXT NOT NULL
);

CREATE TABLE source_scope_units (
    production_contract_id TEXT NOT NULL
        REFERENCES production_source_contracts(production_contract_id),
    scope_unit_id TEXT NOT NULL,
    scope_kind TEXT NOT NULL CHECK (
        scope_kind IN ('database', 'table', 'media_policy')
    ),
    outcome TEXT NOT NULL CHECK (
        outcome IN ('normalized', 'opaque', 'excluded', 'missing', 'failed')
    ),
    reason_code TEXT,
    expected_occurrence_count INTEGER,
    PRIMARY KEY (production_contract_id, scope_unit_id)
);

CREATE TABLE source_occurrences (
    occurrence_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES import_runs(run_id),
    production_contract_id TEXT NOT NULL
        REFERENCES production_source_contracts(production_contract_id),
    scope_unit_id TEXT NOT NULL,
    object_class TEXT NOT NULL CHECK (
        object_class IN ('sqlite_table_occurrence', 'physical_media_candidate')
    ),
    source_locator_json TEXT NOT NULL,
    source_locator_sha256 TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (
        outcome IN ('normalized', 'opaque', 'excluded', 'missing', 'failed')
    ),
    reason_code TEXT,
    payload_json TEXT,
    payload_sha256 TEXT,
    source_size INTEGER,
    type_fingerprint TEXT,
    FOREIGN KEY (production_contract_id, scope_unit_id)
        REFERENCES source_scope_units(production_contract_id, scope_unit_id),
    UNIQUE (run_id, occurrence_id),
    UNIQUE (production_contract_id, source_locator_sha256)
);

CREATE TABLE cas_objects (
    object_sha256 TEXT PRIMARY KEY,
    object_size INTEGER NOT NULL,
    object_kind TEXT NOT NULL,
    first_run_id TEXT NOT NULL REFERENCES import_runs(run_id)
);

CREATE TABLE source_occurrence_cas_refs (
    occurrence_id TEXT NOT NULL
        REFERENCES source_occurrences(occurrence_id),
    object_sha256 TEXT NOT NULL REFERENCES cas_objects(object_sha256),
    ref_kind TEXT NOT NULL CHECK (
        ref_kind IN (
            'source_media',
            'large_blob',
            'image_blob',
            'non_utf8_text'
        )
    ),
    field_selector TEXT,
    PRIMARY KEY (occurrence_id, object_sha256, ref_kind, field_selector)
);

CREATE TABLE coverage_assertions (
    run_id TEXT PRIMARY KEY REFERENCES import_runs(run_id),
    expected_count INTEGER NOT NULL,
    normalized_count INTEGER NOT NULL,
    opaque_count INTEGER NOT NULL,
    excluded_count INTEGER NOT NULL,
    missing_count INTEGER NOT NULL,
    failed_count INTEGER NOT NULL,
    scope_unit_count INTEGER NOT NULL,
    excluded_scope_unit_count INTEGER NOT NULL,
    source_object_coverage_complete INTEGER NOT NULL CHECK (
        source_object_coverage_complete IN (0, 1)
    ),
    media_cas_coverage_complete INTEGER NOT NULL CHECK (
        media_cas_coverage_complete IN (0, 1)
    ),
    CHECK (
        expected_count
        = normalized_count + opaque_count + excluded_count
          + missing_count + failed_count
    )
);

CREATE TABLE static_checkpoints (
    production_contract_id TEXT PRIMARY KEY
        REFERENCES production_source_contracts(production_contract_id),
    checkpoint_kind TEXT NOT NULL CHECK (
        checkpoint_kind = 'sealed_snapshot_inventory'
    ),
    cursor_json TEXT CHECK (cursor_json IS NULL),
    committed_run_id TEXT NOT NULL REFERENCES import_runs(run_id),
    updated_at TEXT NOT NULL
);

CREATE INDEX idx_source_occurrences_run_outcome
ON source_occurrences(run_id, outcome);

CREATE INDEX idx_source_occurrence_refs_object
ON source_occurrence_cas_refs(object_sha256);

CREATE INDEX idx_import_runs_production_contract
ON import_runs(production_contract_id);
