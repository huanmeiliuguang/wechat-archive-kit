from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from wechat_archive.analysis.real_artifact import write_json
from wechat_archive.config import ArchiveConfig
from wechat_archive.experiments import (
    official_backup_full_materialization as materialization,
)
from wechat_archive.experiments.official_backup_packed_cas import PackedCas


SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64
PASSPHRASE = b"0123456789abcdef0123456789abcdef"


def _encrypt_media_fixture(value: bytes) -> bytes:
    padding = 16 - (len(value) % 16)
    encryptor = Cipher(
        algorithms.AES(PASSPHRASE[:16]),
        modes.ECB(),
    ).encryptor()
    return encryptor.update(value + bytes([padding]) * padding) + (
        encryptor.finalize()
    )


def _insert_extent(
    connection: sqlite3.Connection,
    extent_id: str = "official-text-extent-" + "1" * 64,
) -> None:
    connection.execute(
        "INSERT INTO text_extent_ledger VALUES(?,?,?,?,?,?,?,?,?,?)",
        (
            extent_id,
            SHA_A,
            0,
            16,
            SHA_B,
            0,
            0,
            0,
            "recognized",
            None,
        ),
    )


def _insert_message(
    connection: sqlite3.Connection,
    message_id: str,
    *,
    ordinal: int,
    extent_id: str = "official-text-extent-" + "1" * 64,
) -> None:
    connection.execute(
        "INSERT INTO message_ledger VALUES(?,?,?,?,?,?)",
        (
            message_id,
            extent_id,
            ordinal,
            SHA_C,
            "recognized",
            None,
        ),
    )


def _insert_media(
    connection: sqlite3.Connection,
    occurrence_id: str,
    *,
    map_key: str,
    plaintext_bytes: int,
    width: int,
    height: int,
) -> None:
    plaintext_sha256 = hashlib.sha256(
        occurrence_id.encode("ascii")
    ).hexdigest()
    pack_id = int(map_key)
    connection.execute(
        "INSERT INTO cas_objects VALUES(?,?,?,?,?)",
        (
            plaintext_sha256,
            plaintext_bytes,
            pack_id,
            0,
            plaintext_bytes,
        ),
    )
    connection.execute(
        "INSERT INTO media_objects VALUES("
        "?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            occurrence_id,
            map_key,
            SHA_A,
            1,
            16,
            SHA_B,
            plaintext_sha256,
            plaintext_bytes,
            pack_id,
            0,
            "decoded_static_image",
            "png",
            width,
            height,
            "static",
            None,
        ),
    )


def _safe_report() -> dict[str, object]:
    return materialization._materialization_report(
        code_commit="1" * 40,
        source_id="official-backup-source-r0",
        intake_id="official-backup-intake-r0",
        intake_manifest_sha256=SHA_A,
        keyring_id="official-backup-keyring-r0",
        schema_id="official-backup-schema-r0",
        schema_manifest_sha256=SHA_B,
        p2_id="official-backup-e2-protobuf-compatibility-r0",
        p2_manifest_sha256=SHA_C,
        snapshot_id="official-backup-full-r0",
        snapshot_manifest_sha256="d" * 64,
        plan_id="official-backup-full-plan-r0",
        plan_manifest_sha256="e" * 64,
        materialization_id="official-backup-full-materialization-r0",
        budget={
            "authorized_bytes": 200_000_000_000,
            "current_scope_logical_bytes": 1,
            "future_media_cas_upper_bound_bytes": 2,
            "projected_scope_bytes": 3,
            "remaining_authorized_bytes": 199_999_999_997,
            "filesystem_free_bytes": -1,
        },
        text={
            "planned_extent_count": 1,
            "ciphertext_bytes": 16,
            "recognized_extent_count": 1,
            "partial_extent_count": 0,
            "failed_extent_count": 0,
            "message_count": 1,
            "recognized_message_count": 1,
            "opaque_message_count": 0,
            "media_reference_count": 0,
        },
        media={
            "planned_object_count": 1,
            "fragment_count": 1,
            "ciphertext_bytes": 16,
            "static_object_count": 1,
            "opaque_object_count": 0,
            "failed_object_count": 0,
            "cas_reference_count": 1,
            "cas_unique_object_count": 1,
            "cas_unique_bytes": 8,
            "association_row_count": 1,
        },
        resolution={"resolved": 0, "missing": 0, "ambiguous": 0},
    )


class StableOccurrenceTests(unittest.TestCase):
    def test_extent_id_is_deterministic_and_locator_bound(self) -> None:
        first = materialization.extent_occurrence_id(
            snapshot_manifest_sha256=SHA_A,
            member_sha256=SHA_B,
            offset=32,
            length=64,
        )
        second = materialization.extent_occurrence_id(
            snapshot_manifest_sha256=SHA_A,
            member_sha256=SHA_B,
            offset=32,
            length=64,
        )
        moved = materialization.extent_occurrence_id(
            snapshot_manifest_sha256=SHA_A,
            member_sha256=SHA_B,
            offset=48,
            length=64,
        )
        self.assertEqual(first, second)
        self.assertRegex(first, r"^official-text-extent-[0-9a-f]{64}$")
        self.assertNotEqual(first, moved)

    def test_media_id_hides_map_key_and_binds_plan(self) -> None:
        first = materialization.media_occurrence_id(
            snapshot_manifest_sha256=SHA_A,
            map_key="private-media-key",
            canonical_plan_sha256=SHA_B,
        )
        changed = materialization.media_occurrence_id(
            snapshot_manifest_sha256=SHA_A,
            map_key="private-media-key",
            canonical_plan_sha256=SHA_C,
        )
        self.assertRegex(first, r"^official-media-occurrence-[0-9a-f]{64}$")
        self.assertNotIn("private-media-key", first)
        self.assertNotEqual(first, changed)


class MaterializationDatabaseTests(unittest.TestCase):
    def test_independent_replay_rejects_same_count_association_and_preference_swaps(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            connection = materialization._create_database(
                Path(temporary) / "materialization.sqlite"
            )
            aggregate = sqlite3.connect(":memory:")
            aggregate.execute(
                "CREATE TABLE MsgMedia("
                "MediaId INTEGER,MediaIdStr TEXT,MsgSegmentId INTEGER)"
            )
            extent_id = "official-text-extent-" + "1" * 64
            message_id = "official-message-" + "2" * 64
            small = "official-media-occurrence-" + "3" * 64
            large = "official-media-occurrence-" + "4" * 64
            _insert_extent(connection, extent_id)
            _insert_message(
                connection,
                message_id,
                ordinal=0,
                extent_id=extent_id,
            )
            _insert_media(
                connection,
                small,
                map_key="1",
                plaintext_bytes=1_000,
                width=100,
                height=100,
            )
            _insert_media(
                connection,
                large,
                map_key="2",
                plaintext_bytes=900,
                width=200,
                height=150,
            )
            connection.executemany(
                "INSERT INTO message_media_refs VALUES(?,?,?)",
                (
                    (message_id, 0, "small"),
                    (message_id, 1, "large"),
                ),
            )
            associations = (
                (1, "small", 10, small),
                (2, "large", 10, large),
            )
            connection.executemany(
                "INSERT INTO media_identifiers VALUES(?,?,?,?)",
                associations,
            )
            aggregate.executemany(
                "INSERT INTO MsgMedia VALUES(?,?,?)",
                (row[:3] for row in associations),
            )
            materialization._resolve_message_media(connection)
            self.assertEqual(
                materialization._verify_association_resolution_preferences(
                    aggregate, connection
                ),
                {
                    "resolved": 2,
                    "missing": 0,
                    "ambiguous": 0,
                    "association_row_count": 2,
                },
            )

            connection.execute(
                "UPDATE media_identifiers SET media_occurrence_id="
                "CASE media_id WHEN 1 THEN ? ELSE ? END",
                (large, small),
            )
            with self.assertRaises(
                materialization.OfficialBackupFullMaterializationError
            ) as association_error:
                materialization._verify_association_resolution_preferences(
                    aggregate, connection
                )
            self.assertEqual(
                association_error.exception.code,
                "media_association_replay_mismatch",
            )

            connection.executemany(
                "UPDATE media_identifiers SET media_occurrence_id=? "
                "WHERE media_id=?",
                ((small, 1), (large, 2)),
            )
            connection.execute(
                "UPDATE message_media_preferences "
                "SET preferred_media_occurrence_id=?",
                (small,),
            )
            with self.assertRaises(
                materialization.OfficialBackupFullMaterializationError
            ) as preference_error:
                materialization._verify_association_resolution_preferences(
                    aggregate, connection
                )
            self.assertEqual(
                preference_error.exception.code,
                "media_preference_replay_mismatch",
            )
            aggregate.close()
            connection.close()

    def test_database_enforces_terminal_status_and_foreign_keys(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            connection = materialization._create_database(
                Path(temporary) / "materialization.sqlite"
            )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "INSERT INTO text_extent_ledger VALUES("
                    "?,?,?,?,?,?,?,?,?,?)",
                    (
                        "extent-invalid",
                        SHA_A,
                        0,
                        16,
                        SHA_B,
                        0,
                        0,
                        0,
                        "not-terminal",
                        None,
                    ),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                _insert_message(
                    connection,
                    "official-message-" + "2" * 64,
                    ordinal=0,
                )
            connection.close()

    def test_database_rejects_duplicate_message_ordinal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            connection = materialization._create_database(
                Path(temporary) / "materialization.sqlite"
            )
            _insert_extent(connection)
            _insert_message(
                connection,
                "official-message-" + "2" * 64,
                ordinal=0,
            )
            with self.assertRaises(sqlite3.IntegrityError):
                _insert_message(
                    connection,
                    "official-message-" + "3" * 64,
                    ordinal=0,
                )
            connection.close()

    def test_open_database_rejects_hardlinked_staging_member(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = root / "original.sqlite"
            connection = materialization._create_database(original)
            connection.close()
            linked = root / "linked.sqlite"
            os.link(original, linked)
            with self.assertRaises(Exception):
                opened = materialization._open_materialization_database(
                    linked, writable=True
                )
                opened.close()

    def test_message_media_resolution_closes_all_outcomes_and_ranks_larger(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            connection = materialization._create_database(
                Path(temporary) / "materialization.sqlite"
            )
            extent_id = "official-text-extent-" + "1" * 64
            message_id = "official-message-" + "2" * 64
            _insert_extent(connection, extent_id)
            _insert_message(
                connection,
                message_id,
                ordinal=0,
                extent_id=extent_id,
            )
            small = "official-media-occurrence-" + "3" * 64
            large = "official-media-occurrence-" + "4" * 64
            other = "official-media-occurrence-" + "5" * 64
            _insert_media(
                connection,
                small,
                map_key="1",
                plaintext_bytes=1_000,
                width=100,
                height=100,
            )
            _insert_media(
                connection,
                large,
                map_key="2",
                plaintext_bytes=900,
                width=200,
                height=150,
            )
            _insert_media(
                connection,
                other,
                map_key="3",
                plaintext_bytes=2_000,
                width=50,
                height=50,
            )
            refs = (
                (message_id, 0, "small"),
                (message_id, 1, "large"),
                (message_id, 2, "missing"),
                (message_id, 3, "ambiguous"),
            )
            connection.executemany(
                "INSERT INTO message_media_refs VALUES(?,?,?)", refs
            )
            connection.executemany(
                "INSERT INTO media_identifiers VALUES(?,?,?,?)",
                (
                    (1, "small", 10, small),
                    (2, "large", 10, large),
                    (3, "ambiguous", 10, small),
                    (4, "ambiguous", 10, other),
                ),
            )
            counts = materialization._resolve_message_media(connection)
            self.assertEqual(
                counts, {"resolved": 2, "missing": 1, "ambiguous": 1}
            )
            preferred = connection.execute(
                "SELECT preferred_media_occurrence_id,"
                "original_role_verified "
                "FROM message_media_preferences "
                "WHERE message_occurrence_id=?",
                (message_id,),
            ).fetchone()
            self.assertEqual(preferred, (large, 0))
            connection.close()


class MediaPlanHelperTests(unittest.TestCase):
    def test_completed_media_associations_are_rebuilt_on_resume(self) -> None:
        ciphertext = _encrypt_media_fixture(b"opaque")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            snapshot = root / "snapshot"
            member = snapshot / "payload" / "BAK_0_MEDIA"
            member.parent.mkdir(parents=True)
            member.write_bytes(ciphertext)
            records = {
                "BAK_0_MEDIA": {
                    "sha256": hashlib.sha256(ciphertext).hexdigest(),
                    "size": len(ciphertext),
                }
            }
            aggregate = sqlite3.connect(":memory:")
            aggregate.executescript(
                """
                CREATE TABLE MsgFileSegment(
                    MapKey TEXT,
                    InnerOffSet INTEGER,
                    Length INTEGER,
                    TotalLen INTEGER,
                    OffSet INTEGER,
                    FileName TEXT
                );
                CREATE TABLE MsgMedia(
                    MediaId INTEGER,
                    MediaIdStr TEXT,
                    MsgSegmentId INTEGER
                );
                """
            )
            aggregate.execute(
                "INSERT INTO MsgFileSegment VALUES(?,?,?,?,?,?)",
                ("7", 0, len(ciphertext), len(ciphertext), 0, "BAK_0_MEDIA"),
            )
            aggregate.execute(
                "INSERT INTO MsgMedia VALUES(?,?,?)",
                (7, "synthetic-media-id", 1),
            )
            destination = materialization._create_database(
                root / "materialization.sqlite"
            )
            cas_root = root / "cas"
            with (
                mock.patch.object(
                    materialization, "EXPECTED_MEDIA_OBJECTS", 1
                ),
                mock.patch.object(
                    materialization, "EXPECTED_MEDIA_FRAGMENTS", 1
                ),
                mock.patch.object(
                    materialization,
                    "EXPECTED_MEDIA_CIPHERTEXT_UPPER_BYTES",
                    len(ciphertext),
                ),
            ):
                first = materialization._materialize_media(
                    aggregate,
                    destination,
                    snapshot_root=snapshot,
                    records=records,
                    snapshot_manifest_sha256=SHA_A,
                    key_bytes=bytearray(PASSPHRASE),
                    cas_root=cas_root,
                )
                second = materialization._materialize_media(
                    aggregate,
                    destination,
                    snapshot_root=snapshot,
                    records=records,
                    snapshot_manifest_sha256=SHA_A,
                    key_bytes=bytearray(PASSPHRASE),
                    cas_root=cas_root,
                )
            self.assertEqual(first["planned_object_count"], 1)
            self.assertEqual(first["association_row_count"], 1)
            self.assertEqual(second, first)
            self.assertEqual(
                destination.execute(
                    "SELECT media_id,media_identifier,msg_segment_id "
                    "FROM media_identifiers"
                ).fetchall(),
                [(7, "synthetic-media-id", 1)],
            )
            destination.close()
            aggregate.close()

    def test_unaligned_fragments_are_closed_and_exact_duplicates_deduplicate(
        self,
    ) -> None:
        rows = (
            ("1", 0, 7, 16, 0, "BAK_0_MEDIA"),
            ("1", 0, 7, 16, 0, "BAK_0_MEDIA"),
            ("1", 7, 9, 16, 7, "BAK_0_MEDIA"),
        )
        fragments, summary = materialization._normalized_media_fragments(
            rows,
            container_sizes={"BAK_0_MEDIA": 16},
        )
        self.assertTrue(summary["closed"])
        self.assertEqual(summary["duplicate_extra"], 1)
        self.assertEqual(len(fragments), 2)
        self.assertEqual(
            [item["length"] for item in fragments],
            [7, 9],
        )

    def test_fragment_gap_fails_closed(self) -> None:
        rows = (
            ("1", 0, 7, 16, 0, "BAK_0_MEDIA"),
            ("1", 8, 8, 16, 8, "BAK_0_MEDIA"),
        )
        with self.assertRaises(
            materialization.OfficialBackupFullMaterializationError
        ) as raised:
            materialization._normalized_media_fragments(
                rows,
                container_sizes={"BAK_0_MEDIA": 16},
            )
        self.assertEqual(raised.exception.code, "media_plan_not_closed")


class ManifestAndCasVerificationTests(unittest.TestCase):
    def test_hashing_writer_is_size_and_content_exact(self) -> None:
        writer = materialization._HashingNullWriter()
        self.assertEqual(writer.write(b"alpha"), 5)
        self.assertEqual(writer.write(memoryview(b"-beta")), 5)
        self.assertEqual(writer.size, 10)
        self.assertEqual(
            writer.digest.hexdigest(),
            hashlib.sha256(b"alpha-beta").hexdigest(),
        )

    def test_specialized_manifest_closes_exact_member_set(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            staging = Path(temporary) / "staging"
            pack_root = staging / "cas" / "packs"
            pack_root.mkdir(parents=True)
            (staging / materialization.DATABASE_NAME).write_bytes(b"db")
            write_json(staging / materialization.REPORT_NAME, {"safe": True})
            write_json(staging / materialization.RECEIPT_NAME, {"safe": True})
            pack = pack_root / "pack-000000.bin"
            pack.write_bytes(b"payload")
            metadata = pack.stat()
            pack_records = {
                "cas/packs/pack-000000.bin": {
                    "size": metadata.st_size,
                    "mtime_ns": metadata.st_mtime_ns,
                    "sha256": hashlib.sha256(b"payload").hexdigest(),
                }
            }
            manifest_sha256 = materialization._specialized_manifest(
                staging, pack_records=pack_records
            )
            raw = (staging / "manifest.json").read_bytes()
            self.assertEqual(
                hashlib.sha256(raw).hexdigest(), manifest_sha256
            )
            manifest = json.loads(raw)
            self.assertEqual(manifest["file_count"], 4)
            self.assertNotIn(
                "manifest.json",
                {record["path"] for record in manifest["files"]},
            )

    def test_specialized_manifest_rejects_unlisted_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            staging = Path(temporary) / "staging"
            (staging / "cas" / "packs").mkdir(parents=True)
            (staging / materialization.DATABASE_NAME).write_bytes(b"db")
            write_json(staging / materialization.REPORT_NAME, {"safe": True})
            write_json(staging / materialization.RECEIPT_NAME, {"safe": True})
            (staging / "unexpected.bin").write_bytes(b"not allowed")
            with self.assertRaises(
                materialization.OfficialBackupFullMaterializationError
            ) as raised:
                materialization._specialized_manifest(
                    staging, pack_records={}
                )
            self.assertEqual(
                raised.exception.code, "staging_member_set_mismatch"
            )

    def test_packed_cas_verifier_rehashes_and_closes_mirror_index(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            staging = Path(temporary) / "staging"
            staging.mkdir()
            connection = materialization._create_database(
                staging / materialization.DATABASE_NAME
            )
            store = PackedCas(
                staging / "cas",
                connection,
                pack_size_bytes=64,
            )
            created = store.put_stream(
                [b"alpha", b"-beta"],
                expected_max_size=10,
                expected_size=10,
            )
            store.commit()
            connection.execute(
                "INSERT INTO cas_objects VALUES(?,?,?,?,?)",
                (
                    created.sha256,
                    created.size,
                    created.pack_id,
                    created.offset,
                    created.size,
                ),
            )
            connection.commit()
            store.close()
            summary, records = materialization._verify_packed_cas(
                staging, connection
            )
            self.assertEqual(summary["object_count"], 1)
            self.assertEqual(summary["payload_bytes"], 10)
            self.assertEqual(
                set(records), {"cas/packs/pack-000000.bin"}
            )
            connection.close()

    def test_packed_cas_verifier_rejects_index_mirror_omission(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            staging = Path(temporary) / "staging"
            staging.mkdir()
            connection = materialization._create_database(
                staging / materialization.DATABASE_NAME
            )
            store = PackedCas(
                staging / "cas",
                connection,
                pack_size_bytes=64,
            )
            store.put_stream(
                [b"payload"],
                expected_max_size=7,
                expected_size=7,
            )
            store.commit()
            store.close()
            with self.assertRaises(
                materialization.OfficialBackupFullMaterializationError
            ) as raised:
                materialization._verify_packed_cas(staging, connection)
            self.assertEqual(
                raised.exception.code, "packed_cas_verification_failed"
            )
            connection.close()

    def test_regular_file_hash_rejects_hardlink(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = root / "original.bin"
            linked = root / "linked.bin"
            original.write_bytes(b"payload")
            os.link(original, linked)
            with self.assertRaises(Exception) as raised:
                materialization._hash_regular_file(original)
            self.assertEqual(
                getattr(raised.exception, "code", None),
                "artifact_member_unsafe",
            )


class StateAndSensitiveOutputTests(unittest.TestCase):
    def test_budget_gate_uses_real_filesystem_free_space(self) -> None:
        plan_report = {
            "full_plan": {
                "media": {
                    "ciphertext_upper_bound_bytes": 100,
                }
            }
        }
        required = (
            100
            + materialization.MESSAGE_AUTHORITY_RESERVE_BYTES
            + materialization.FIXED_RUNTIME_RESERVE_BYTES
        )
        disk_usage = type(
            "DiskUsage",
            (),
            {"total": required, "used": 0, "free": required},
        )()
        with (
            mock.patch.object(
                materialization,
                "_current_scope_logical_bytes",
                return_value=0,
            ),
            mock.patch.object(
                materialization.shutil,
                "disk_usage",
                return_value=disk_usage,
            ) as observed_disk_usage,
        ):
            budget = materialization._budget_gate(
                Path("G:/materialization"),
                plan_report=plan_report,
                budget_bytes=materialization.SPACE_BUDGET_BYTES,
            )
        observed_disk_usage.assert_called_once_with(
            Path("G:/materialization")
        )
        self.assertEqual(budget["filesystem_free_bytes"], required)
        self.assertEqual(
            budget["filesystem_required_free_bytes"], required
        )

        disk_usage.free = required - 1
        with (
            mock.patch.object(
                materialization,
                "_current_scope_logical_bytes",
                return_value=0,
            ),
            mock.patch.object(
                materialization.shutil,
                "disk_usage",
                return_value=disk_usage,
            ),
            self.assertRaises(
                materialization.OfficialBackupFullMaterializationError
            ) as raised,
        ):
            materialization._budget_gate(
                Path("G:/materialization"),
                plan_report=plan_report,
                budget_bytes=materialization.SPACE_BUDGET_BYTES,
            )
        self.assertEqual(
            raised.exception.code, "filesystem_space_insufficient"
        )

    def test_all_five_existing_active_pointers_are_explicitly_addressable(
        self,
    ) -> None:
        workspace = Path("G:/private-workspace")
        config = ArchiveConfig(
            workspace=workspace,
            client_version="4.1.0.21",
            exe_path=Path("C:/Weixin/Weixin.exe"),
            dll_path=Path("C:/Weixin/Weixin.dll"),
            keyring_path=Path("G:/private-keyring.json"),
        )
        self.assertEqual(
            (
                config.active_archive_version_pointer,
                config.active_identity_projection_pointer,
                config.active_media_link_projection_pointer,
                config.active_media_retention_extension_pointer,
                config.active_video_association_projection_pointer,
            ),
            (
                workspace / "archive" / "active-version.json",
                workspace
                / "archive"
                / "active-identity-projection.json",
                workspace
                / "archive"
                / "active-media-link-projection.json",
                workspace
                / "archive"
                / "active-media-retention-extension.json",
                workspace
                / "archive"
                / "active-video-association-projection.json",
            ),
        )

    def test_pointer_commitments_cover_five_and_reject_duplicates(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pointers = tuple(root / f"active-{index}.json" for index in range(5))
            for index, pointer in enumerate(pointers):
                pointer.write_bytes(f'{{"version":{index}}}\n'.encode("ascii"))
            commitments = materialization._pointer_commitments(pointers)
            self.assertEqual(len(commitments), 5)
            self.assertEqual(
                commitments,
                tuple(
                    hashlib.sha256(pointer.read_bytes()).hexdigest()
                    for pointer in pointers
                ),
            )
            with self.assertRaises(
                materialization.OfficialBackupFullMaterializationError
            ) as raised:
                materialization._pointer_commitments(
                    (*pointers[:4], pointers[0])
                )
            self.assertEqual(raised.exception.code, "active_pointer_unsafe")

    def test_resume_requires_exact_interrupted_state_binding(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            operation = output / "runtime" / "wp32-m1-test"
            operation.mkdir(parents=True)
            write_json(
                operation / "state.json",
                {
                    "code_commit": "1" * 40,
                    "materialization_artifact_id": (
                        "official-backup-full-materialization-r0"
                    ),
                    "operation_id": "wp32-m1-test",
                    "schema_version": 1,
                    "state": "interrupted",
                },
            )
            observed = materialization._operation_start(
                output,
                "wp32-m1-test",
                "1" * 40,
                materialization_id=(
                    "official-backup-full-materialization-r0"
                ),
                resume=True,
            )
            self.assertEqual(observed, operation)
            with self.assertRaises(
                materialization.OfficialBackupFullMaterializationError
            ) as raised:
                materialization._operation_start(
                    output,
                    "wp32-m1-test",
                    "2" * 40,
                    materialization_id=(
                        "official-backup-full-materialization-r0"
                    ),
                    resume=True,
                )
            self.assertEqual(raised.exception.code, "resume_binding_invalid")

    def test_public_report_is_aggregate_only_and_sensitive_injection_fails(
        self,
    ) -> None:
        report = _safe_report()
        materialization._reject_sensitive_output(report)
        serialized = json.dumps(report, sort_keys=True)
        self.assertNotIn("private body", serialized)
        self.assertNotIn("wxid_", serialized)
        self.assertNotIn("G:\\\\", serialized)
        report["body"] = "private body"
        with self.assertRaises(Exception) as raised:
            materialization._reject_sensitive_output(report)
        self.assertEqual(
            getattr(raised.exception, "code", None), "sensitive_output"
        )

    def test_read_exact_range_is_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "member.bin"
            path.write_bytes(b"0123456789")
            value = materialization._read_exact_range(
                path,
                offset=2,
                length=4,
                expected_size=10,
            )
            self.assertEqual(bytes(value), b"2345")
            with self.assertRaises(
                materialization.OfficialBackupFullMaterializationError
            ) as raised:
                materialization._read_exact_range(
                    path,
                    offset=8,
                    length=4,
                    expected_size=10,
                )
            self.assertEqual(raised.exception.code, "range_invalid")


if __name__ == "__main__":
    unittest.main()
