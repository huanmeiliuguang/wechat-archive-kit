from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from wechat_archive.analysis.real_artifact import (
    build_and_verify_staging_manifest,
    publish_staging_directory,
    write_json,
)
from wechat_archive.experiments import (
    official_backup_authority_composite as a1,
)
from wechat_archive.query import official_composite_archive as a2
from wechat_archive.query.semantic_archive import (
    _create_database,
    _finalize_database,
    mark_semantic_version_verified,
)


SOURCE_ID = "official-backup-source-test"
MATERIALIZATION_ID = "official-backup-full-materialization-a2-test"
PC_ID = "archive-version-semantic-a2-test"
A1_ID = "official-backup-authority-composite-a2-test"
A2_ID = "official-backup-query-projection-a2-test"
COMMIT = "2" * 40
HASH_A = "a" * 64
SELF = "self-user"
PEER = "pc-peer"
PAYLOAD = b"\x89PNG\r\n\x1a\nsynthetic-image"
PAYLOAD_SHA256 = hashlib.sha256(PAYLOAD).hexdigest()


def _publish(root: Path, artifact_id: str) -> tuple[Path, str]:
    staging = root / f"{artifact_id}.staging"
    destination = root / artifact_id
    manifest_sha256 = build_and_verify_staging_manifest(staging)
    publish_staging_directory(
        staging,
        destination,
        manifest_sha256=manifest_sha256,
    )
    return destination, manifest_sha256


def _make_materialization(
    root: Path,
    *,
    overlap_pc_peer: bool = False,
) -> tuple[Path, str]:
    staging = root / f"{MATERIALIZATION_ID}.staging"
    packs = staging / "cas" / "packs"
    packs.mkdir(parents=True)
    connection = sqlite3.connect(
        staging / a1.MATERIALIZATION_DATABASE
    )
    connection.executescript(
        """
        CREATE TABLE text_extent_ledger(
            extent_occurrence_id TEXT PRIMARY KEY
        );
        CREATE TABLE message_ledger(
            message_occurrence_id TEXT PRIMARY KEY,
            extent_occurrence_id TEXT NOT NULL,
            message_ordinal INTEGER NOT NULL,
            raw_message_sha256 TEXT NOT NULL,
            terminal_status TEXT NOT NULL
        );
        CREATE TABLE messages(
            message_occurrence_id TEXT PRIMARY KEY,
            message_type INTEGER,
            timestamp_ms INTEGER,
            from_user TEXT,
            to_user TEXT,
            body TEXT,
            body_sha256 TEXT,
            semantic_status TEXT NOT NULL
        );
        CREATE TABLE media_objects(
            media_occurrence_id TEXT PRIMARY KEY,
            canonical_plan_sha256 TEXT NOT NULL,
            fragment_count INTEGER NOT NULL,
            ciphertext_bytes INTEGER NOT NULL,
            ciphertext_sha256 TEXT,
            plaintext_sha256 TEXT,
            plaintext_bytes INTEGER,
            cas_pack_id INTEGER,
            cas_offset INTEGER,
            decode_state TEXT,
            format_family TEXT,
            width INTEGER,
            height INTEGER,
            terminal_status TEXT NOT NULL,
            error_code TEXT
        );
        CREATE TABLE cas_objects(
            plaintext_sha256 TEXT PRIMARY KEY,
            plaintext_bytes INTEGER NOT NULL,
            pack_id INTEGER NOT NULL,
            pack_offset INTEGER NOT NULL,
            pack_length INTEGER NOT NULL
        );
        CREATE TABLE message_media_resolution(
            message_occurrence_id TEXT NOT NULL,
            media_ordinal INTEGER NOT NULL,
            media_occurrence_id TEXT,
            resolution_status TEXT NOT NULL
        );
        CREATE TABLE message_media_preferences(
            message_occurrence_id TEXT PRIMARY KEY,
            preferred_media_occurrence_id TEXT NOT NULL,
            preference_algorithm_version TEXT NOT NULL,
            preferred_display_role TEXT NOT NULL,
            original_role_verified INTEGER NOT NULL
        );
        """
    )
    connection.execute(
        "INSERT INTO text_extent_ledger VALUES(?)",
        ("extent-a2",),
    )
    for ordinal in range(12):
        occurrence_id = f"official-{ordinal:02d}"
        body = f"historical-{ordinal:02d}"
        connection.execute(
            "INSERT INTO message_ledger VALUES(?,?,?,?,?)",
            (
                occurrence_id,
                "extent-a2",
                ordinal,
                hashlib.sha256(occurrence_id.encode()).hexdigest(),
                "recognized",
            ),
        )
        connection.execute(
            "INSERT INTO messages VALUES(?,?,?,?,?,?,?,?)",
            (
                occurrence_id,
                1,
                1_600_000_000_000 + ordinal * 1000,
                SELF,
                (
                    PEER
                    if overlap_pc_peer and ordinal == 0
                    else f"official-peer-{ordinal:02d}"
                ),
                body,
                hashlib.sha256(body.encode()).hexdigest(),
                "historical_semantic_candidate_v1",
            ),
        )
    connection.execute(
        "INSERT INTO cas_objects VALUES(?,?,?,?,?)",
        (PAYLOAD_SHA256, len(PAYLOAD), 0, 0, len(PAYLOAD)),
    )
    connection.execute(
        "INSERT INTO media_objects VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            "media-a2",
            HASH_A,
            1,
            len(PAYLOAD),
            HASH_A,
            PAYLOAD_SHA256,
            len(PAYLOAD),
            0,
            0,
            "decoded",
            "png",
            64,
            32,
            "static",
            None,
        ),
    )
    connection.execute(
        "INSERT INTO message_media_resolution VALUES(?,?,?,?)",
        ("official-00", 0, "media-a2", "resolved"),
    )
    connection.execute(
        "INSERT INTO message_media_preferences VALUES(?,?,?,?,?)",
        (
            "official-00",
            "media-a2",
            a1.IMAGE_PREFERENCE_VERSION,
            "preferred_display",
            0,
        ),
    )
    connection.commit()
    connection.close()
    for pack_id in range(18):
        (packs / f"pack-{pack_id:06d}.bin").write_bytes(
            PAYLOAD if pack_id == 0 else b"x"
        )
    write_json(
        staging / a1.MATERIALIZATION_REPORT,
        {
            "artifact_kind": "official_backup_full_materialization",
            "bindings": {"snapshot_manifest_sha256": HASH_A},
            "contracts": {"cas_physical_copy_count": 1},
            "coverage": {
                "backupfiles_live_source_accessed": False,
                "semantic_coverage_complete": False,
            },
            "format": {"protobuf_schema_verified": False},
            "materialization_artifact_id": MATERIALIZATION_ID,
            "media": {
                "cas_unique_bytes": len(PAYLOAD),
                "cas_unique_object_count": 1,
                "failed_object_count": 0,
                "opaque_object_count": 0,
                "planned_object_count": 1,
                "static_object_count": 1,
            },
            "message_media_resolution": {
                "ambiguous": 0,
                "missing": 0,
                "resolved": 1,
            },
            "text": {"message_count": 12},
        },
    )
    write_json(
        staging / a1.MATERIALIZATION_RECEIPT,
        {
            "independent_media_payload_replay": True,
            "independent_packed_cas_verification": True,
            "independent_text_payload_replay": True,
            "materialization_artifact_id": MATERIALIZATION_ID,
            "result": "success",
        },
    )
    return _publish(root, MATERIALIZATION_ID)


def _make_pc_archive(
    root: Path,
    semantic_runtime: Path,
    *,
    inconsistent_rollup: bool = False,
) -> tuple[Path, str]:
    staging = root / f"{PC_ID}.staging"
    staging.mkdir(parents=True)
    connection = _create_database(staging / "query.sqlite")
    peer_hash = hashlib.md5(PEER.encode()).hexdigest()
    connection.execute(
        "INSERT INTO sender_names VALUES(?,?,?,?)",
        ("msg", 1, SELF, "sender-1"),
    )
    connection.execute(
        "INSERT INTO sessions VALUES(?,?,?,?,?)",
        ("session-1", PEER, peer_hash, 1_700_000_001, 1_700_000_001),
    )
    connection.executemany(
        """
        INSERT INTO messages(
            message_seq,snapshot_local_message_id,conversation_id,
            database_selector,scope_unit_id,local_id,server_id,
            local_type,type_label,create_time_raw,sent_at_unix,
            sender_id_raw,sender_username,body,body_format,
            direct_cas_ref_count,resource_match_count
        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            (
                1,
                "pc-message-1",
                peer_hash,
                "msg",
                "scope-pc",
                1,
                101,
                1,
                "unknown",
                1_700_000_000,
                1_700_000_000,
                1,
                None,
                "pc-one",
                "plain_text_candidate",
                0,
                0,
            ),
            (
                3,
                "pc-message-2",
                peer_hash,
                "msg",
                "scope-pc",
                2,
                102,
                1,
                "unknown",
                1_700_000_001,
                1_700_000_001,
                1,
                None,
                "pc-two",
                "plain_text_candidate",
                0,
                0,
            ),
        ),
    )
    _finalize_database(connection)
    if inconsistent_rollup:
        connection.execute(
            """
            UPDATE conversations
            SET last_timestamp_raw=NULL,last_timestamp_unix=NULL
            WHERE conversation_id=?
            """,
            (peer_hash,),
        )
        connection.commit()
    connection.close()
    write_json(
        staging / "archive-summary.json",
        {
            "artifact_id": PC_ID,
            "artifact_kind": "semantic_archive_version",
            "authority_id": "authority-test",
            "authority_manifest_sha256": HASH_A,
            "message_count": 2,
            "message_scope_count": 1,
            "neutral_archive_version_id": "neutral-test",
            "neutral_archive_version_manifest_sha256": HASH_A,
            "production_contract_id": "contract-test",
            "production_contract_manifest_sha256": HASH_A,
            "semantic_contract": "snapshot-local-message-query-v1",
            "semantic_interpretation": "snapshot_local_messages_v1",
        },
    )
    write_json(staging / "query-contract.json", {"schema_version": 1})
    write_json(staging / "semantic-evidence.json", {"schema_version": 1})
    artifact, manifest_sha256 = _publish(root, PC_ID)
    mark_semantic_version_verified(
        semantic_runtime,
        artifact_id=PC_ID,
        manifest_sha256=manifest_sha256,
    )
    return artifact, manifest_sha256


def _make_a1(
    root: Path,
    materialization: Path,
    materialization_hash: str,
    pc_archive: Path,
    pc_hash: str,
) -> tuple[Path, str]:
    pointers = []
    pointer_root = root / "pointers"
    pointer_root.mkdir()
    for number in range(5):
        pointer = pointer_root / f"active-{number}.json"
        write_json(pointer, {"schema_version": 1, "value": number})
        pointers.append(pointer)
    output = root / "a1-output"
    created = a1.create_official_backup_authority_composite(
        materialization_root=materialization,
        pc_archive_root=pc_archive,
        output_root=output,
        source_id=SOURCE_ID,
        materialization_id=MATERIALIZATION_ID,
        materialization_manifest_sha256=materialization_hash,
        pc_archive_version_id=PC_ID,
        pc_archive_manifest_sha256=pc_hash,
        a1_id=A1_ID,
        operation_id="wp32-a1-a2-create",
        code_commit=COMMIT,
        protected_active_pointer_paths=tuple(pointers),
    )
    if created["reconciliation"]["source_only"] != 12:
        raise AssertionError("synthetic A1 fixture is not source-only")
    verified = (
        a1.verify_and_publish_official_backup_authority_composite(
            materialization_root=materialization,
            pc_archive_root=pc_archive,
            output_root=output,
            source_id=SOURCE_ID,
            materialization_id=MATERIALIZATION_ID,
            materialization_manifest_sha256=materialization_hash,
            pc_archive_version_id=PC_ID,
            pc_archive_manifest_sha256=pc_hash,
            a1_id=A1_ID,
            creator_operation_id="wp32-a1-a2-create",
            operation_id="wp32-a1-a2-verify",
            code_commit=COMMIT,
            protected_active_pointer_paths=tuple(pointers),
        )
    )
    return output / "derived" / A1_ID, verified["manifest_sha256"]


class OfficialCompositeArchiveTests(unittest.TestCase):
    def _inputs(
        self,
        root: Path,
        *,
        inconsistent_pc_rollup: bool = False,
        overlap_pc_peer: bool = False,
    ) -> dict[str, object]:
        semantic_runtime = root / "semantic-runtime"
        materialization, materialization_hash = _make_materialization(
            root / "materializations",
            overlap_pc_peer=overlap_pc_peer,
        )
        pc_archive, pc_hash = _make_pc_archive(
            root / "pc",
            semantic_runtime,
            inconsistent_rollup=inconsistent_pc_rollup,
        )
        a1_artifact, a1_hash = _make_a1(
            root,
            materialization,
            materialization_hash,
            pc_archive,
            pc_hash,
        )
        return {
            "semantic_runtime": semantic_runtime,
            "materialization": materialization,
            "materialization_hash": materialization_hash,
            "pc_archive": pc_archive,
            "pc_hash": pc_hash,
            "a1_artifact": a1_artifact,
            "a1_hash": a1_hash,
        }

    def test_creator_rebuilds_pc_and_overlap_conversation_rollups(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            values = self._inputs(
                root,
                inconsistent_pc_rollup=True,
                overlap_pc_peer=True,
            )
            output = root / "a2-output"
            staging = root / "a2-staging"
            runtime = root / "a2-runtime"
            common = {
                "materialization_root": values["materialization"],
                "a1_root": values["a1_artifact"],
                "pc_archive_root": values["pc_archive"],
                "output_root": output,
                "staging_root": staging,
                "runtime_root": runtime,
                "semantic_runtime_root": values["semantic_runtime"],
                "source_id": SOURCE_ID,
                "materialization_id": MATERIALIZATION_ID,
                "materialization_manifest_sha256": values[
                    "materialization_hash"
                ],
                "a1_id": A1_ID,
                "a1_manifest_sha256": values["a1_hash"],
                "pc_archive_version_id": PC_ID,
                "pc_archive_manifest_sha256": values["pc_hash"],
                "a2_id": A2_ID,
                "code_commit": COMMIT,
                "space_budget_bytes": 20_000_000_000,
            }
            with mock.patch.object(
                a2.shutil,
                "disk_usage",
                return_value=SimpleNamespace(free=20_000_000_000),
            ):
                a2.create_official_composite_archive(
                    **common,
                    operation_id="wp32-a2-create-rollup",
                    io_rate_limit_bps=64 * 1024 * 1024,
                )
            database = staging / f"{A2_ID}.staging" / "query.sqlite"
            connection = sqlite3.connect(database)
            try:
                evidence = a2._conversation_projection_counts(connection)
            finally:
                connection.close()
            self.assertEqual(evidence["value_mismatch_count"], 0)
            verified = a2.verify_and_publish_official_composite_archive(
                **common,
                creator_operation_id="wp32-a2-create-rollup",
                operation_id="wp32-a2-verify-rollup",
            )
            self.assertEqual(verified["verifier_result"], "success")

    def test_repair_preserves_failed_seed_and_repairs_only_rollups(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            values = self._inputs(root)
            output = root / "a2-output"
            staging = root / "a2-staging"
            runtime = root / "a2-runtime"
            common = {
                "materialization_root": values["materialization"],
                "a1_root": values["a1_artifact"],
                "pc_archive_root": values["pc_archive"],
                "output_root": output,
                "staging_root": staging,
                "runtime_root": runtime,
                "semantic_runtime_root": values["semantic_runtime"],
                "source_id": SOURCE_ID,
                "materialization_id": MATERIALIZATION_ID,
                "materialization_manifest_sha256": values[
                    "materialization_hash"
                ],
                "a1_id": A1_ID,
                "a1_manifest_sha256": values["a1_hash"],
                "pc_archive_version_id": PC_ID,
                "pc_archive_manifest_sha256": values["pc_hash"],
                "code_commit": COMMIT,
                "space_budget_bytes": 20_000_000_000,
            }
            creator_operation = "wp32-a2-create-repair-seed"
            verifier_operation = "wp32-a2-verify-repair-seed"
            with mock.patch.object(
                a2.shutil,
                "disk_usage",
                return_value=SimpleNamespace(free=20_000_000_000),
            ):
                a2.create_official_composite_archive(
                    **common,
                    a2_id=A2_ID,
                    operation_id=creator_operation,
                    io_rate_limit_bps=64 * 1024 * 1024,
                )
            failed_staging = staging / f"{A2_ID}.staging"
            failed_database = failed_staging / "query.sqlite"
            connection = sqlite3.connect(failed_database)
            connection.execute(
                """
                UPDATE conversations
                SET last_timestamp_unix=NULL
                WHERE conversation_id=(
                    SELECT conversation_id FROM conversations
                    ORDER BY conversation_id LIMIT 1
                )
                """
            )
            connection.commit()
            connection.close()
            summary_path = failed_staging / "archive-summary.json"
            summary = json.loads(summary_path.read_bytes())
            with failed_database.open("rb") as stream:
                summary["query_database_sha256"] = hashlib.file_digest(
                    stream,
                    "sha256",
                ).hexdigest()
            summary["query_database_bytes"] = failed_database.stat().st_size
            write_json(summary_path, summary)
            with self.assertRaises(
                a2.OfficialCompositeArchiveError
            ) as failed:
                a2.verify_and_publish_official_composite_archive(
                    **common,
                    a2_id=A2_ID,
                    creator_operation_id=creator_operation,
                    operation_id=verifier_operation,
                )
            self.assertEqual(
                failed.exception.code,
                "conversation_projection_failed",
            )
            failed_sha256 = hashlib.sha256(
                failed_database.read_bytes()
            ).hexdigest()
            repaired_id = f"{A2_ID}-repaired"
            repair_operation = "wp32-a2-create-repaired"
            with mock.patch.object(
                a2.shutil,
                "disk_usage",
                return_value=SimpleNamespace(free=20_000_000_000),
            ):
                repaired = (
                    a2.repair_official_composite_conversation_rollups(
                        **common,
                        failed_a2_id=A2_ID,
                        failed_creator_operation_id=creator_operation,
                        failed_verifier_operation_id=verifier_operation,
                        a2_id=repaired_id,
                        operation_id=repair_operation,
                        io_rate_limit_bps=64 * 1024 * 1024,
                    )
                )
            self.assertEqual(
                repaired["pre_repair_value_mismatch_count"],
                1,
            )
            self.assertEqual(
                hashlib.sha256(failed_database.read_bytes()).hexdigest(),
                failed_sha256,
            )
            self.assertFalse((failed_staging / "COMPLETE").exists())
            repaired_summary = json.loads(
                (
                    staging
                    / f"{repaired_id}.staging"
                    / "archive-summary.json"
                ).read_bytes()
            )
            self.assertEqual(
                repaired_summary["repair_provenance"][
                    "repair_scope"
                ],
                "conversation_rollup_only",
            )
            verified = a2.verify_and_publish_official_composite_archive(
                **common,
                a2_id=repaired_id,
                creator_operation_id=repair_operation,
                operation_id="wp32-a2-verify-repaired",
            )
            self.assertEqual(verified["verifier_result"], "success")

    def test_creator_verifier_preserve_pc_and_resolve_media(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            values = self._inputs(root)
            output = root / "a2-output"
            staging = root / "a2-staging"
            runtime = root / "a2-runtime"
            with mock.patch.object(
                a2.shutil,
                "disk_usage",
                return_value=SimpleNamespace(free=20_000_000_000),
            ):
                created = a2.create_official_composite_archive(
                    materialization_root=values["materialization"],
                    a1_root=values["a1_artifact"],
                    pc_archive_root=values["pc_archive"],
                    output_root=output,
                    staging_root=staging,
                    runtime_root=runtime,
                    semantic_runtime_root=values["semantic_runtime"],
                    source_id=SOURCE_ID,
                    materialization_id=MATERIALIZATION_ID,
                    materialization_manifest_sha256=values[
                        "materialization_hash"
                    ],
                    a1_id=A1_ID,
                    a1_manifest_sha256=values["a1_hash"],
                    pc_archive_version_id=PC_ID,
                    pc_archive_manifest_sha256=values["pc_hash"],
                    a2_id=A2_ID,
                    operation_id="wp32-a2-create-test",
                    code_commit=COMMIT,
                    space_budget_bytes=20_000_000_000,
                    io_rate_limit_bps=64 * 1024 * 1024,
                )
            self.assertEqual(created["composite_message_count"], 14)
            self.assertFalse(
                (staging / f"{A2_ID}.staging" / "COMPLETE").exists()
            )
            verified = a2.verify_and_publish_official_composite_archive(
                materialization_root=values["materialization"],
                a1_root=values["a1_artifact"],
                pc_archive_root=values["pc_archive"],
                output_root=output,
                staging_root=staging,
                runtime_root=runtime,
                semantic_runtime_root=values["semantic_runtime"],
                source_id=SOURCE_ID,
                materialization_id=MATERIALIZATION_ID,
                materialization_manifest_sha256=values[
                    "materialization_hash"
                ],
                a1_id=A1_ID,
                a1_manifest_sha256=values["a1_hash"],
                pc_archive_version_id=PC_ID,
                pc_archive_manifest_sha256=values["pc_hash"],
                a2_id=A2_ID,
                creator_operation_id="wp32-a2-create-test",
                operation_id="wp32-a2-verify-test",
                code_commit=COMMIT,
                space_budget_bytes=20_000_000_000,
            )
            artifact = output / A2_ID
            self.assertTrue((artifact / "COMPLETE").is_file())
            self.assertEqual(verified["official_message_count"], 12)
            summary = json.loads(
                (artifact / "archive-summary.json").read_bytes()
            )
            self.assertEqual(
                summary["creator_database_validation"],
                "complete_query_replay_digests_and_file_sha256",
            )
            self.assertEqual(summary["creator_mode"], "from_bound_sources")
            self.assertEqual(summary["message_digest_order"], "message_seq")
            self.assertEqual(
                summary["message_body_integrity_basis"],
                "query_database_sha256_and_exact_source_replay",
            )
            receipt = json.loads(
                (
                    runtime
                    / "wp32-a2-verify-test"
                    / "verification-receipt.json"
                ).read_bytes()
            )
            self.assertEqual(
                receipt["database_integrity_method"],
                (
                    "sqlite_quick_check_exact_source_replay_digests_"
                    "and_file_sha256"
                ),
            )
            connection = sqlite3.connect(artifact / "query.sqlite")
            try:
                pc_rows = connection.execute(
                    """
                    SELECT snapshot_local_message_id,body
                    FROM messages
                    WHERE database_selector='msg'
                    ORDER BY message_seq
                    """
                ).fetchall()
            finally:
                connection.close()
            self.assertEqual(
                pc_rows,
                [("pc-message-1", "pc-one"), ("pc-message-2", "pc-two")],
            )
            connection = sqlite3.connect(artifact / "query.sqlite")
            try:
                first_official_sequence = connection.execute(
                    """
                    SELECT min(message_seq) FROM composite_message_sources
                    WHERE source_type='official_backup'
                    """
                ).fetchone()[0]
            finally:
                connection.close()
            self.assertEqual(first_official_sequence, 4)
            media = a2.official_media_query(
                artifact / "query.sqlite",
                message_id="official:official-00",
            )
            self.assertEqual(media["result_count"], 1)
            self.assertEqual(
                media["results"][0]["association_status"],
                "exact_archive_object_link",
            )
            self.assertEqual(
                media["results"][0]["availability_status"],
                "renderable_static",
            )
            self.assertEqual(
                media["results"][0]["decode_state"],
                "decoded_static_image",
            )
            self.assertEqual(
                media["results"][0]["media_url"],
                f"/official-media/{PAYLOAD_SHA256}",
            )
            context = a2.prepare_official_media_context(
                artifact,
                values["materialization"].parent,
            )
            payload, content_type = a2.resolve_official_media_bytes(
                artifact / "query.sqlite",
                context,
                PAYLOAD_SHA256,
            )
            self.assertEqual(payload, PAYLOAD)
            self.assertEqual(content_type, "image/png")

    def test_verifier_rejects_tampered_projection_without_complete(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            values = self._inputs(root)
            output = root / "a2-output"
            staging = root / "a2-staging"
            runtime = root / "a2-runtime"
            arguments = {
                "materialization_root": values["materialization"],
                "a1_root": values["a1_artifact"],
                "pc_archive_root": values["pc_archive"],
                "output_root": output,
                "staging_root": staging,
                "runtime_root": runtime,
                "semantic_runtime_root": values["semantic_runtime"],
                "source_id": SOURCE_ID,
                "materialization_id": MATERIALIZATION_ID,
                "materialization_manifest_sha256": values[
                    "materialization_hash"
                ],
                "a1_id": A1_ID,
                "a1_manifest_sha256": values["a1_hash"],
                "pc_archive_version_id": PC_ID,
                "pc_archive_manifest_sha256": values["pc_hash"],
                "a2_id": A2_ID,
                "code_commit": COMMIT,
                "space_budget_bytes": 20_000_000_000,
            }
            with mock.patch.object(
                a2.shutil,
                "disk_usage",
                return_value=SimpleNamespace(free=20_000_000_000),
            ):
                a2.create_official_composite_archive(
                    **arguments,
                    operation_id="wp32-a2-create-tamper",
                    io_rate_limit_bps=64 * 1024 * 1024,
                )
            database = staging / f"{A2_ID}.staging" / "query.sqlite"
            connection = sqlite3.connect(database)
            connection.execute(
                "UPDATE messages SET body='tampered' WHERE message_seq=1"
            )
            connection.commit()
            connection.close()
            summary_path = (
                staging / f"{A2_ID}.staging" / "archive-summary.json"
            )
            summary = json.loads(summary_path.read_bytes())
            with database.open("rb") as stream:
                summary["query_database_sha256"] = hashlib.file_digest(
                    stream,
                    "sha256",
                ).hexdigest()
            summary["query_database_bytes"] = database.stat().st_size
            write_json(summary_path, summary)
            with self.assertRaises(a2.OfficialCompositeArchiveError):
                a2.verify_and_publish_official_composite_archive(
                    **arguments,
                    creator_operation_id="wp32-a2-create-tamper",
                    operation_id="wp32-a2-verify-tamper",
                )
            self.assertFalse((output / A2_ID / "COMPLETE").exists())
            self.assertFalse(
                (
                    staging
                    / f"{A2_ID}.staging"
                    / "COMPLETE"
                ).exists()
            )

    def test_salvage_preserves_failed_seed_and_publishes_new_artifact(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            values = self._inputs(root)
            output = root / "a2-output"
            staging = root / "a2-staging"
            runtime = root / "a2-runtime"
            common = {
                "materialization_root": values["materialization"],
                "a1_root": values["a1_artifact"],
                "pc_archive_root": values["pc_archive"],
                "output_root": output,
                "staging_root": staging,
                "runtime_root": runtime,
                "semantic_runtime_root": values["semantic_runtime"],
                "source_id": SOURCE_ID,
                "materialization_id": MATERIALIZATION_ID,
                "materialization_manifest_sha256": values[
                    "materialization_hash"
                ],
                "a1_id": A1_ID,
                "a1_manifest_sha256": values["a1_hash"],
                "pc_archive_version_id": PC_ID,
                "pc_archive_manifest_sha256": values["pc_hash"],
                "code_commit": COMMIT,
                "space_budget_bytes": 20_000_000_000,
            }
            failed_operation = "wp32-a2-create-salvage-seed"
            with mock.patch.object(
                a2.shutil,
                "disk_usage",
                return_value=SimpleNamespace(free=20_000_000_000),
            ):
                a2.create_official_composite_archive(
                    **common,
                    a2_id=A2_ID,
                    operation_id=failed_operation,
                    io_rate_limit_bps=64 * 1024 * 1024,
                )
            failed_staging = staging / f"{A2_ID}.staging"
            for name in (
                "archive-summary.json",
                "query-contract.json",
                "semantic-evidence.json",
            ):
                (failed_staging / name).unlink()
            a2._write_state(
                runtime / failed_operation,
                a2_id=A2_ID,
                operation_id=failed_operation,
                code_commit=COMMIT,
                state="failed",
                error_code="a2_create_failed",
            )
            salvaged_id = f"{A2_ID}-salvaged"
            salvage_operation = "wp32-a2-create-salvaged"
            with mock.patch.object(
                a2.shutil,
                "disk_usage",
                return_value=SimpleNamespace(free=20_000_000_000),
            ):
                salvaged = a2.salvage_official_composite_archive(
                    **common,
                    failed_a2_id=A2_ID,
                    failed_creator_operation_id=failed_operation,
                    a2_id=salvaged_id,
                    operation_id=salvage_operation,
                    io_rate_limit_bps=64 * 1024 * 1024,
                )
            salvaged_staging = staging / f"{salvaged_id}.staging"
            self.assertEqual(
                salvaged["creator_mode"],
                "stable_copy_of_committed_failed_staging",
            )
            self.assertEqual(
                set(path.name for path in failed_staging.iterdir()),
                {"query.sqlite"},
            )
            self.assertFalse((failed_staging / "COMPLETE").exists())
            self.assertEqual(
                hashlib.sha256(
                    (failed_staging / "query.sqlite").read_bytes()
                ).hexdigest(),
                hashlib.sha256(
                    (salvaged_staging / "query.sqlite").read_bytes()
                ).hexdigest(),
            )
            summary = json.loads(
                (salvaged_staging / "archive-summary.json").read_bytes()
            )
            self.assertEqual(
                summary["salvage_provenance"]["source_artifact_id"],
                A2_ID,
            )
            verified = a2.verify_and_publish_official_composite_archive(
                **{
                    key: value
                    for key, value in common.items()
                    if key != "code_commit"
                },
                a2_id=salvaged_id,
                creator_operation_id=salvage_operation,
                operation_id="wp32-a2-verify-salvaged",
                code_commit=COMMIT,
            )
            self.assertEqual(verified["verifier_result"], "success")
            self.assertTrue((output / salvaged_id / "COMPLETE").is_file())


if __name__ == "__main__":
    unittest.main()
