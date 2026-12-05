from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wechat_archive.analysis.real_artifact import RealDiscoveryError
from wechat_archive.analysis.static_storage_profile import (
    PAYLOAD_FILES,
    SHAPES,
    _reject_sensitive_fields,
    publish_real_static_storage_profile,
    verify_real_static_storage_profile,
)


COMMIT = "1" * 40
MEDIA_ID = "media-census-" + "2" * 32
MEDIA_HASH = "3" * 64


class StaticStorageProfileTests(unittest.TestCase):
    def _fixture(self, root: Path) -> tuple[dict[str, object], dict[str, Path]]:
        media = root / "media" / MEDIA_ID
        native = root / "native"
        topology = root / "topology"
        locks = root / "locks"
        snapshots = root / "snapshots"
        materializations = root / "materializations"
        schemas = root / "schemas"
        derived = root / "derived"
        scratch = root / "scratch"
        runtime = root / "runtime"
        for path in (
            media,
            native,
            topology,
            locks,
            snapshots,
            materializations,
            schemas,
            derived,
            scratch,
            runtime,
        ):
            path.mkdir(parents=True)
        source_id = "pc-local-full-fixture"
        snapshot = snapshots / source_id
        payload = snapshot / "source" / "account-1"
        payload.mkdir(parents=True)
        media_file = payload / "Media" / "sample.jpg"
        media_file.parent.mkdir()
        media_bytes = b"\xff\xd8\xff\xe0fixture-media"
        media_file.write_bytes(media_bytes)
        materialization = materializations / source_id
        database = materialization / "databases" / "db" / "message.db"
        database.parent.mkdir(parents=True)
        connection = sqlite3.connect(database)
        connection.execute(
            "CREATE TABLE messages("
            "chat_id TEXT, sender_id TEXT, create_time INTEGER, "
            "message_type TEXT, content TEXT, media_path TEXT)"
        )
        rows = [
            (
                f"chat-{index % 3}",
                f"sender-{index % 5}",
                index,
                f"type-{index % 2}",
                f"fixture body {index}",
                f"Media/sample-{index}.jpg",
            )
            for index in range(24)
        ]
        connection.executemany(
            "INSERT INTO messages VALUES(?,?,?,?,?,?)", rows
        )
        connection.execute(
            "INSERT INTO messages VALUES("
            "'chat-invalid','sender-invalid',25,'type-invalid',"
            "CAST(X'80FF' AS TEXT),'Media/invalid.jpg')"
        )
        connection.execute(
            "CREATE INDEX idx_messages_time ON messages(create_time)"
        )
        connection.commit()
        connection.close()
        context: dict[str, object] = {
            "media_evidence": {
                "artifact_id": MEDIA_ID,
                "manifest_sha256": MEDIA_HASH,
                "source_native_architecture_id": (
                    "native-architecture-" + "4" * 32
                ),
                "source_native_architecture_manifest_sha256": "5" * 64,
            },
            "media_manifest_sha256": MEDIA_HASH,
            "input_lock_id": "verified-input-lock-" + "6" * 32,
            "input_lock_manifest_sha256": "7" * 64,
            "receipt": {
                "snapshot": {
                    "artifact_id": source_id,
                    "manifest_sha256": "8" * 64,
                },
                "materialization": {
                    "artifact_id": source_id,
                    "manifest_sha256": "9" * 64,
                },
                "schema_inventory": {
                    "artifact_id": source_id,
                    "manifest_sha256": "a" * 64,
                },
            },
            "snapshot": snapshot,
            "materialization": materialization,
            "materialization_manifest_sha256": "9" * 64,
            "coverage": {
                "databases": [
                    {
                        "relative_path": "db/message.db",
                        "status": "materialized",
                    }
                ]
            },
            "dispositions": [
                {
                    "source_relative_path": "Media/sample.jpg",
                    "size": len(media_bytes),
                    "sha256": hashlib.sha256(media_bytes).hexdigest(),
                }
            ],
        }
        paths = {
            "media": media,
            "native": native,
            "topology": topology,
            "locks": locks,
            "snapshots": snapshots,
            "materializations": materializations,
            "schemas": schemas,
            "derived": derived,
            "scratch": scratch,
            "runtime": runtime,
        }
        return context, paths

    def _publish(
        self, context: dict[str, object], paths: dict[str, Path]
    ) -> Path:
        with mock.patch(
            "wechat_archive.analysis.static_storage_profile._load_context",
            return_value=context,
        ):
            return publish_real_static_storage_profile(
                paths["media"],
                paths["native"],
                paths["topology"],
                paths["locks"],
                paths["snapshots"],
                paths["materializations"],
                paths["schemas"],
                paths["derived"],
                paths["scratch"],
                code_commit=COMMIT,
                runtime_root=paths["runtime"],
                operation_id="wp14-test-001",
                clock=lambda: "2026-07-27T00:00:00+00:00",
            )

    def test_publish_and_independent_verify(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            context, paths = self._fixture(Path(temporary))
            artifact = self._publish(context, paths)
            self.assertEqual(
                set(PAYLOAD_FILES) | {"manifest.json", "COMPLETE"},
                {path.name for path in artifact.iterdir()},
            )
            with mock.patch(
                "wechat_archive.analysis.static_storage_profile._load_context",
                return_value=context,
            ):
                receipt = verify_real_static_storage_profile(
                    artifact,
                    paths["media"].parent,
                    paths["native"],
                    paths["topology"],
                    paths["locks"],
                    paths["snapshots"],
                    paths["materializations"],
                    paths["schemas"],
                    paths["scratch"],
                )
            self.assertEqual(20, receipt["query_case_count"])
            self.assertEqual(1, receipt["materialized_database_count"])
            self.assertEqual("success", receipt["verifier_conclusion"])
            aggregate = json.loads(
                (artifact / "aggregate-profile.json").read_text()
            )
            self.assertEqual(
                1, aggregate["invalid_utf8_text_value_count"]
            )
            workload = json.loads(
                (artifact / "benchmark-workload-manifest.json").read_text()
            )
            self.assertEqual(set(SHAPES), {
                case["shape_id"] for case in workload["cases"]
            })

    def test_tampered_artifact_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            context, paths = self._fixture(Path(temporary))
            artifact = self._publish(context, paths)
            report = artifact / "qualification-report.json"
            report.write_bytes(report.read_bytes() + b" ")
            with self.assertRaises(RealDiscoveryError):
                verify_real_static_storage_profile(
                    artifact,
                    paths["media"].parent,
                    paths["native"],
                    paths["topology"],
                    paths["locks"],
                    paths["snapshots"],
                    paths["materializations"],
                    paths["schemas"],
                    paths["scratch"],
                )

    def test_source_binding_change_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            context, paths = self._fixture(Path(temporary))
            artifact = self._publish(context, paths)
            changed = dict(context)
            changed["media_manifest_sha256"] = "b" * 64
            with mock.patch(
                "wechat_archive.analysis.static_storage_profile._load_context",
                return_value=changed,
            ):
                with self.assertRaises(RealDiscoveryError) as raised:
                    verify_real_static_storage_profile(
                        artifact,
                        paths["media"].parent,
                        paths["native"],
                        paths["topology"],
                        paths["locks"],
                        paths["snapshots"],
                        paths["materializations"],
                        paths["schemas"],
                        paths["scratch"],
                    )
            self.assertEqual(
                "static_profile_source_binding_invalid",
                raised.exception.code,
            )

    def test_sensitive_public_field_fails_closed(self) -> None:
        with self.assertRaises(RealDiscoveryError) as raised:
            _reject_sensitive_fields({"content": "private fixture"})
        self.assertEqual(
            "static_profile_sensitive_output", raised.exception.code
        )

    def test_failed_publish_leaves_no_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            context, paths = self._fixture(Path(temporary))
            with mock.patch(
                "wechat_archive.analysis.static_storage_profile._load_context",
                return_value=context,
            ), mock.patch(
                "wechat_archive.analysis.static_storage_profile."
                "publish_staging_directory",
                side_effect=RealDiscoveryError(
                    "forced_publish_failure", "forced"
                ),
            ):
                with self.assertRaises(RealDiscoveryError):
                    publish_real_static_storage_profile(
                        paths["media"],
                        paths["native"],
                        paths["topology"],
                        paths["locks"],
                        paths["snapshots"],
                        paths["materializations"],
                        paths["schemas"],
                        paths["derived"],
                        paths["scratch"],
                        code_commit=COMMIT,
                        runtime_root=paths["runtime"],
                        operation_id="wp14-test-failure",
                        clock=lambda: "2026-07-27T00:00:00+00:00",
                    )
            staged = list(paths["derived"].glob(".staging-*"))
            self.assertEqual(1, len(staged))
            self.assertFalse((staged[0] / "COMPLETE").exists())


if __name__ == "__main__":
    unittest.main()
