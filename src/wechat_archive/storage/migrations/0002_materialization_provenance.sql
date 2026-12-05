CREATE TABLE materializations (
    materialization_id TEXT PRIMARY KEY,
    snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id),
    manifest_sha256 TEXT NOT NULL,
    coverage_report_sha256 TEXT NOT NULL,
    verification_contract TEXT NOT NULL,
    coverage_scope TEXT NOT NULL,
    materializer_version TEXT NOT NULL,
    verified_at TEXT NOT NULL
);

ALTER TABLE import_runs
ADD COLUMN materialization_id TEXT REFERENCES materializations(materialization_id);

ALTER TABLE import_runs
ADD COLUMN coverage_scope TEXT;

ALTER TABLE import_runs
ADD COLUMN expected_item_count INTEGER;

ALTER TABLE import_runs
ADD COLUMN normalized_count INTEGER NOT NULL DEFAULT 0;

ALTER TABLE import_runs
ADD COLUMN opaque_count INTEGER NOT NULL DEFAULT 0;

CREATE TABLE message_observation_runs (
    observation_id INTEGER NOT NULL
        REFERENCES message_observations(observation_id),
    run_id TEXT NOT NULL REFERENCES import_runs(run_id),
    PRIMARY KEY (observation_id, run_id)
);

ALTER TABLE checkpoints
ADD COLUMN committed_run_id TEXT REFERENCES import_runs(run_id);

CREATE INDEX idx_materializations_snapshot
ON materializations(snapshot_id);

CREATE INDEX idx_import_runs_materialization
ON import_runs(materialization_id);
