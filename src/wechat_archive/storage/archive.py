from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from .cas import ContentAddressedStore


MIGRATION_VERSION = 3
_MIGRATION_NAME = re.compile(r"^(?P<version>\d{4})_[a-z0-9_]+\.sql$")


class ArchiveError(RuntimeError):
    pass


@dataclass(frozen=True)
class ImportMessage:
    source_conversation_id: str
    conversation_kind: str
    source_message_id: str
    message_type: str
    body_text: str | None
    source_locator: str
    opaque_payload: bytes | None = None
    opaque_type_fingerprint: str | None = None


@dataclass(frozen=True)
class VerifiedMaterialization:
    materialization_id: str
    snapshot_id: str
    snapshot_manifest_sha256: str
    manifest_sha256: str
    coverage_report_sha256: str
    verification_contract: str
    coverage_scope: str
    materializer_version: str


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_hash(value: object) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _require_sha256(value: str, field: str) -> None:
    if (
        len(value) != 64
        or value != value.lower()
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ArchiveError(f"{field} must be a lowercase SHA-256")


class ArchiveStore:
    def __init__(self, database: Path, cas_root: Path):
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self.cas = ContentAddressedStore(cas_root)
        self._initialize()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database, timeout=30.0)
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA synchronous = FULL")
        connection.execute("PRAGMA busy_timeout = 30000")
        return connection

    def _initialize(self) -> None:
        migration_root = Path(__file__).with_name("migrations")
        migrations: list[tuple[int, Path, bytes, str]] = []
        for path in sorted(migration_root.glob("*.sql")):
            match = _MIGRATION_NAME.fullmatch(path.name)
            if match is None:
                raise ArchiveError("archive migration filename is invalid")
            version = int(match.group("version"))
            migration = path.read_bytes()
            migrations.append(
                (
                    version,
                    path,
                    migration,
                    hashlib.sha256(migration).hexdigest(),
                )
            )
        if [item[0] for item in migrations] != list(
            range(1, MIGRATION_VERSION + 1)
        ):
            raise ArchiveError("archive migration sequence is incomplete")
        connection = self.connect()
        try:
            # Production imports use one writer and publish an immutable DB.
            # DELETE avoids retaining a WAL whose reset semantics vary across
            # the currently pinned SQLite runtime.
            connection.execute("PRAGMA journal_mode = DELETE")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    checksum TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                )
                """
            )
            connection.commit()
            for version, _path, migration, checksum in migrations:
                row = connection.execute(
                    "SELECT checksum FROM schema_migrations WHERE version = ?",
                    (version,),
                ).fetchone()
                if row is not None:
                    if row[0] != checksum:
                        raise ArchiveError(
                            "archive migration checksum mismatch"
                        )
                    continue
                try:
                    connection.execute("BEGIN IMMEDIATE")
                    for statement in migration.decode("utf-8").split(";"):
                        if statement.strip():
                            connection.execute(statement)
                    connection.execute(
                        """
                        INSERT INTO schema_migrations(
                            version, checksum, applied_at
                        ) VALUES (?, ?, ?)
                        """,
                        (version, checksum, _now()),
                    )
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise
        finally:
            connection.close()

    def import_messages(
        self,
        *,
        run_id: str,
        source_key: str,
        source_kind: str,
        account_locator_hash: str,
        materialization: VerifiedMaterialization,
        parser_version: str,
        messages: Sequence[ImportMessage],
        expected_item_count: int,
        checkpoint_stream: str,
        checkpoint_cursor: object,
        fail_after_items: int | None = None,
    ) -> None:
        if expected_item_count < 0:
            raise ArchiveError("expected item count must not be negative")
        if expected_item_count != len(messages):
            raise ArchiveError("import coverage count does not close")
        for field, value in (
            (
                "snapshot manifest",
                materialization.snapshot_manifest_sha256,
            ),
            ("materialization manifest", materialization.manifest_sha256),
            (
                "materialization coverage report",
                materialization.coverage_report_sha256,
            ),
        ):
            _require_sha256(value, field)
        if not materialization.coverage_scope:
            raise ArchiveError("materialization coverage scope is required")
        prepared: list[tuple[ImportMessage, str | None, int]] = []
        for message in messages:
            if (message.opaque_payload is None) != (
                message.opaque_type_fingerprint is None
            ):
                raise ArchiveError(
                    "opaque payload and type fingerprint must be provided together"
                )
            if message.opaque_payload is None:
                prepared.append((message, None, 0))
            else:
                object_ref = self.cas.put_bytes(message.opaque_payload)
                prepared.append((message, object_ref.sha256, object_ref.size))

        connection = self.connect()
        started_at = _now()
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                INSERT INTO sources(source_key, source_kind, account_locator_hash)
                VALUES (?, ?, ?)
                ON CONFLICT(source_key) DO NOTHING
                """,
                (source_key, source_kind, account_locator_hash),
            )
            source_record = connection.execute(
                """
                SELECT source_id, source_kind, account_locator_hash
                FROM sources WHERE source_key = ?
                """,
                (source_key,),
            ).fetchone()
            if source_record is None:
                raise ArchiveError("source record was not created")
            if (
                source_record[1] != source_kind
                or source_record[2] != account_locator_hash
            ):
                raise ArchiveError("source identity metadata mismatch")
            source_id = int(source_record[0])
            connection.execute(
                """
                INSERT INTO snapshots(
                    snapshot_id, source_id, manifest_sha256, captured_at
                ) VALUES (?, ?, ?, ?)
                ON CONFLICT(snapshot_id) DO NOTHING
                """,
                (
                    materialization.snapshot_id,
                    source_id,
                    materialization.snapshot_manifest_sha256,
                    started_at,
                ),
            )
            snapshot_record = connection.execute(
                """
                SELECT source_id, manifest_sha256
                FROM snapshots WHERE snapshot_id = ?
                """,
                (materialization.snapshot_id,),
            ).fetchone()
            if snapshot_record is None:
                raise ArchiveError("snapshot record was not created")
            if (
                int(snapshot_record[0]) != source_id
                or snapshot_record[1]
                != materialization.snapshot_manifest_sha256
            ):
                raise ArchiveError("snapshot identity metadata mismatch")
            connection.execute(
                """
                INSERT INTO materializations(
                    materialization_id, snapshot_id, manifest_sha256,
                    coverage_report_sha256, verification_contract,
                    coverage_scope, materializer_version, verified_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(materialization_id) DO NOTHING
                """,
                (
                    materialization.materialization_id,
                    materialization.snapshot_id,
                    materialization.manifest_sha256,
                    materialization.coverage_report_sha256,
                    materialization.verification_contract,
                    materialization.coverage_scope,
                    materialization.materializer_version,
                    started_at,
                ),
            )
            materialization_record = connection.execute(
                """
                SELECT snapshot_id, manifest_sha256, coverage_report_sha256,
                       verification_contract, coverage_scope,
                       materializer_version
                FROM materializations
                WHERE materialization_id = ?
                """,
                (materialization.materialization_id,),
            ).fetchone()
            expected_materialization = (
                materialization.snapshot_id,
                materialization.manifest_sha256,
                materialization.coverage_report_sha256,
                materialization.verification_contract,
                materialization.coverage_scope,
                materialization.materializer_version,
            )
            if materialization_record != expected_materialization:
                raise ArchiveError(
                    "materialization identity metadata mismatch"
                )
            connection.execute(
                """
                INSERT INTO import_runs(
                    run_id, snapshot_id, materialization_id, parser_version,
                    coverage_scope, expected_item_count, status, started_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'running', ?)
                """,
                (
                    run_id,
                    materialization.snapshot_id,
                    materialization.materialization_id,
                    parser_version,
                    materialization.coverage_scope,
                    expected_item_count,
                    started_at,
                ),
            )

            for index, (message, opaque_sha256, opaque_size) in enumerate(
                prepared,
                start=1,
            ):
                connection.execute(
                    """
                    INSERT INTO conversations(
                        source_id, source_conversation_id, conversation_kind
                    ) VALUES (?, ?, ?)
                    ON CONFLICT(source_id, source_conversation_id) DO NOTHING
                    """,
                    (
                        source_id,
                        message.source_conversation_id,
                        message.conversation_kind,
                    ),
                )
                identity_sha256 = _canonical_hash(
                    [
                        source_key,
                        message.source_conversation_id,
                        message.source_message_id,
                    ]
                )
                connection.execute(
                    """
                    INSERT INTO messages(
                        source_id, source_conversation_id, source_message_id,
                        identity_sha256
                    ) VALUES (?, ?, ?, ?)
                    ON CONFLICT(
                        source_id, source_conversation_id, source_message_id
                    ) DO NOTHING
                    """,
                    (
                        source_id,
                        message.source_conversation_id,
                        message.source_message_id,
                        identity_sha256,
                    ),
                )
                message_id = int(
                    connection.execute(
                        """
                        SELECT message_id FROM messages
                        WHERE source_id = ?
                          AND source_conversation_id = ?
                          AND source_message_id = ?
                        """,
                        (
                            source_id,
                            message.source_conversation_id,
                            message.source_message_id,
                        ),
                    ).fetchone()[0]
                )
                payload_sha256 = _canonical_hash(
                    {
                        "message_type": message.message_type,
                        "body_text": message.body_text,
                        "opaque_sha256": opaque_sha256,
                    }
                )
                revision = connection.execute(
                    """
                    SELECT revision_id FROM message_revisions
                    WHERE message_id = ? AND payload_sha256 = ?
                    """,
                    (message_id, payload_sha256),
                ).fetchone()
                if revision is None:
                    revision_index = int(
                        connection.execute(
                            """
                            SELECT COALESCE(MAX(revision_index), 0) + 1
                            FROM message_revisions
                            WHERE message_id = ?
                            """,
                            (message_id,),
                        ).fetchone()[0]
                    )
                    cursor = connection.execute(
                        """
                        INSERT INTO message_revisions(
                            message_id, revision_index, payload_sha256,
                            message_type, body_text, parser_version
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            message_id,
                            revision_index,
                            payload_sha256,
                            message.message_type,
                            message.body_text,
                            parser_version,
                        ),
                    )
                    revision_id = int(cursor.lastrowid)
                else:
                    revision_id = int(revision[0])
                connection.execute(
                    """
                    INSERT INTO message_observations(
                        snapshot_id, revision_id, source_locator, observed_at
                    ) VALUES (?, ?, ?, ?)
                    ON CONFLICT(snapshot_id, revision_id, source_locator)
                    DO NOTHING
                    """,
                    (
                        materialization.snapshot_id,
                        revision_id,
                        message.source_locator,
                        _now(),
                    ),
                )
                observation_id = int(
                    connection.execute(
                        """
                        SELECT observation_id
                        FROM message_observations
                        WHERE snapshot_id = ?
                          AND revision_id = ?
                          AND source_locator = ?
                        """,
                        (
                            materialization.snapshot_id,
                            revision_id,
                            message.source_locator,
                        ),
                    ).fetchone()[0]
                )
                connection.execute(
                    """
                    INSERT INTO message_observation_runs(
                        observation_id, run_id
                    ) VALUES (?, ?)
                    ON CONFLICT(observation_id, run_id) DO NOTHING
                    """,
                    (observation_id, run_id),
                )
                item_status = "normalized"
                if opaque_sha256 is not None:
                    item_status = "opaque"
                    connection.execute(
                        """
                        INSERT INTO opaque_objects(
                            revision_id, source_locator, type_fingerprint,
                            object_sha256, object_size, parser_version
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(
                            revision_id, source_locator, object_sha256
                        ) DO NOTHING
                        """,
                        (
                            revision_id,
                            message.source_locator,
                            message.opaque_type_fingerprint,
                            opaque_sha256,
                            opaque_size,
                            parser_version,
                        ),
                    )
                connection.execute(
                    """
                    INSERT INTO import_items(run_id, source_locator, status)
                    VALUES (?, ?, ?)
                    """,
                    (run_id, message.source_locator, item_status),
                )
                if fail_after_items is not None and index >= fail_after_items:
                    raise ArchiveError("synthetic import failure")

            connection.execute(
                """
                INSERT INTO checkpoints(
                    source_id, stream_key, cursor_json, updated_at,
                    committed_run_id
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(source_id, stream_key) DO UPDATE SET
                    cursor_json = excluded.cursor_json,
                    updated_at = excluded.updated_at,
                    committed_run_id = excluded.committed_run_id
                """,
                (
                    source_id,
                    checkpoint_stream,
                    json.dumps(
                        checkpoint_cursor,
                        ensure_ascii=True,
                        sort_keys=True,
                        separators=(",", ":"),
                    ),
                    _now(),
                    run_id,
                ),
            )
            opaque_count = sum(
                1 for _message, sha256, _size in prepared if sha256 is not None
            )
            connection.execute(
                """
                UPDATE import_runs
                SET status = 'complete', completed_at = ?, item_count = ?,
                    normalized_count = ?, opaque_count = ?
                WHERE run_id = ?
                """,
                (
                    _now(),
                    len(messages),
                    len(messages) - opaque_count,
                    opaque_count,
                    run_id,
                ),
            )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def integrity(self) -> dict[str, object]:
        connection = self.connect()
        try:
            return {
                "quick_check": connection.execute(
                    "PRAGMA quick_check"
                ).fetchall(),
                "integrity_check": connection.execute(
                    "PRAGMA integrity_check"
                ).fetchall(),
                "foreign_key_check": connection.execute(
                    "PRAGMA foreign_key_check"
                ).fetchall(),
            }
        finally:
            connection.close()
