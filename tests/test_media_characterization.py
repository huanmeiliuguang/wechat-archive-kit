from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

from PIL import Image

from wechat_archive.analysis.media_characterization import (
    BLOB_KEYS,
    MAX_BLOB_BYTES,
    PHYSICAL_KEYS,
    _blob_result,
    _blob_rows,
    _decode_image,
    _physical_result,
    _reject_sensitive_fields,
    _scale_candidate,
    _summary,
    publish_media_characterization,
    verify_media_characterization,
)
from wechat_archive.analysis.real_artifact import RealDiscoveryError


def _png_bytes(size: tuple[int, int] = (8, 6)) -> bytes:
    import io

    output = io.BytesIO()
    Image.new("RGB", size, (10, 20, 30)).save(output, format="PNG")
    return output.getvalue()


class MediaCharacterizationTests(unittest.TestCase):
    def test_decodes_real_pixels_and_buckets_scale(self) -> None:
        import io

        decoded = _decode_image(
            io.BytesIO(_png_bytes((640, 480))),
            expected_format="png",
        )

        self.assertEqual(decoded["decode_state"], "decoded_static_image")
        self.assertEqual(decoded["decoded_format"], "png")
        self.assertEqual(decoded["pixel_count"], 640 * 480)
        self.assertEqual(
            decoded["scale_candidate"],
            "preview_or_standard_candidate",
        )
        self.assertEqual(
            [
                _scale_candidate(320, 1),
                _scale_candidate(321, 1),
                _scale_candidate(641, 1),
                _scale_candidate(1281, 1),
                _scale_candidate(2561, 1),
                _scale_candidate(None, 1),
            ],
            [
                "small_preview_candidate",
                "preview_or_standard_candidate",
                "standard_candidate",
                "high_resolution_candidate",
                "very_high_resolution_candidate",
                "indeterminate",
            ],
        )

    def test_preserves_truncated_image_as_undecodable(self) -> None:
        import io

        value = _png_bytes()
        decoded = _decode_image(
            io.BytesIO(value[: len(value) // 2]),
            expected_format="png",
        )
        self.assertEqual(
            decoded["decode_state"],
            "recognized_but_undecodable",
        )
        self.assertIsNotNone(decoded["error_code"])

    def test_physical_result_binds_snapshot_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            payload = root / "payload"
            payload.mkdir()
            image = payload / "a.png"
            value = _png_bytes()
            image.write_bytes(value)
            metadata = image.stat()
            source = {
                "source_relative_path": "a.png",
                "sha256": hashlib.sha256(value).hexdigest(),
                "size": len(value),
                "source_mtime_ns": metadata.st_mtime_ns,
            }
            upstream = {
                "occurrence_id": "physical-synthetic",
                "path_digest_sha256": hashlib.sha256(
                    b"a.png"
                ).hexdigest(),
                "source_sha256": source["sha256"],
                "source_size": len(value),
                "signature_format": "png",
            }

            result = _physical_result(payload, source, upstream)

            self.assertEqual(set(result), PHYSICAL_KEYS)
            self.assertEqual(
                result["decode_state"],
                "decoded_static_image",
            )
            source["size"] += 1
            with self.assertRaises(RealDiscoveryError):
                _physical_result(payload, source, upstream)

    def test_blob_outcomes_are_closed_and_do_not_emit_bytes(self) -> None:
        value = _png_bytes()
        digest = hashlib.sha256(value).hexdigest()
        common = {
            "blob_id": "blob-synthetic",
            "database_ref": "a" * 64,
            "table_ref": "b" * 64,
            "field_ref": "c" * 64,
            "physical_hash_counts": Counter({digest: 2}),
        }

        raw = _blob_result(
            **common,
            value_size=len(value),
            value=value,
        )
        embedded_value = b"prefix" + value
        embedded = _blob_result(
            **common,
            value_size=len(embedded_value),
            value=embedded_value,
        )
        opaque = _blob_result(
            **common,
            value_size=3,
            value=b"abc",
        )
        oversized = _blob_result(
            **common,
            value_size=MAX_BLOB_BYTES + 1,
            value=None,
        )

        for result in (raw, embedded, opaque, oversized):
            self.assertEqual(set(result), BLOB_KEYS)
            self.assertNotIn("value", result)
        self.assertEqual(raw["exact_physical_match_count"], 2)
        self.assertEqual(
            embedded["container_state"],
            "embedded_static_image_candidate",
        )
        self.assertEqual(opaque["decode_state"], "not_static_image")
        self.assertEqual(oversized["decode_state"], "oversized_not_read")

    def test_blob_rows_reads_only_candidate_blob_storage_class(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            materialization = Path(temporary) / "materialization"
            databases = materialization / "databases"
            databases.mkdir(parents=True)
            database = databases / "a.db"
            connection = sqlite3.connect(database)
            try:
                connection.execute(
                    "CREATE TABLE items("
                    "id INTEGER PRIMARY KEY,"
                    "image_data BLOB,"
                    "body TEXT,"
                    "other_blob BLOB)"
                )
                connection.executemany(
                    "INSERT INTO items(image_data,body,other_blob)"
                    " VALUES(?,?,?)",
                    (
                        (_png_bytes(), "secret", b"not selected"),
                        (b"opaque", "secret", b"not selected"),
                        ("text-not-blob", "secret", b"not selected"),
                    ),
                )
                connection.commit()
            finally:
                connection.close()
            context = {
                "materialization": materialization,
                "coverage": {
                    "databases": [
                        {
                            "relative_path": "a.db",
                            "status": "materialized",
                        }
                    ]
                },
            }

            rows = list(_blob_rows(context, include_values=True))
            metadata_only = list(
                _blob_rows(context, include_values=False)
            )

            self.assertEqual(len(rows), 2)
            self.assertEqual(
                [identity for identity, _ in rows],
                [identity for identity, _ in metadata_only],
            )
            self.assertTrue(all(value is not None for _, value in rows))
            self.assertTrue(
                all(value is None for _, value in metadata_only)
            )

    def test_blob_rows_defers_table_with_missing_sqlite_module(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "a.db"
            database.touch()
            connection = mock.Mock()

            def execute(sql: str) -> object:
                if sql.startswith("SELECT name FROM sqlite_schema"):
                    return [("virtual_table",)]
                if sql.startswith("PRAGMA table_info"):
                    raise sqlite3.OperationalError(
                        "no such tokenizer: synthetic"
                    )
                raise AssertionError("unexpected SQL")

            connection.execute.side_effect = execute
            counts: Counter[str] = Counter()
            with (
                mock.patch(
                    "wechat_archive.analysis.media_characterization."
                    "_source_databases",
                    return_value=iter([("a" * 64, database)]),
                ),
                mock.patch(
                    "wechat_archive.analysis.media_characterization."
                    "sqlite3.connect",
                    return_value=connection,
                ),
            ):
                rows = list(
                    _blob_rows(
                        {},
                        include_values=False,
                        scope_counts=counts,
                    )
                )
            self.assertEqual(rows, [])
            self.assertEqual(counts["tables_considered"], 1)
            self.assertEqual(counts["tables_schema_unavailable"], 1)
            self.assertEqual(counts["candidate_blob_values"], 0)
            connection.close.assert_called_once()

    def test_summary_recalculates_counts_and_sensitive_fields_fail(self) -> None:
        value = _png_bytes()
        digest = hashlib.sha256(value).hexdigest()
        result = _blob_result(
            blob_id="blob-synthetic",
            database_ref="a" * 64,
            table_ref="b" * 64,
            field_ref="c" * 64,
            value_size=len(value),
            value=value,
            physical_hash_counts=Counter({digest: 1}),
        )
        summary = _summary([result])
        self.assertEqual(summary["count"], 1)
        self.assertEqual(summary["total_bytes"], len(value))
        self.assertEqual(summary["exact_physical_match_count"], 1)
        with self.assertRaises(RealDiscoveryError):
            _reject_sensitive_fields({"body": "secret"})

    def test_publish_verify_and_tamper_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            media_root = root / "media-census-synthetic"
            snapshot = root / "snapshot"
            payload = snapshot / "source" / "account-1"
            materialization = root / "materialization"
            databases = materialization / "databases"
            derived = root / "derived"
            runtime = root / "runtime"
            media_root.mkdir()
            payload.mkdir(parents=True)
            databases.mkdir(parents=True)
            image = payload / "a.png"
            value = _png_bytes((12, 10))
            image.write_bytes(value)
            metadata = image.stat()
            digest = hashlib.sha256(value).hexdigest()
            database = databases / "a.db"
            connection = sqlite3.connect(database)
            try:
                connection.execute(
                    "CREATE TABLE items("
                    "id INTEGER PRIMARY KEY,image_data BLOB)"
                )
                connection.execute(
                    "INSERT INTO items(image_data) VALUES(?)",
                    (value,),
                )
                connection.commit()
            finally:
                connection.close()
            source = {
                "source_relative_path": "a.png",
                "sha256": digest,
                "size": len(value),
                "source_mtime_ns": metadata.st_mtime_ns,
            }
            upstream = {
                "occurrence_id": "physical-synthetic",
                "path_digest_sha256": hashlib.sha256(
                    b"a.png"
                ).hexdigest(),
                "source_sha256": digest,
                "source_size": len(value),
                "signature_format": "png",
            }
            context = {
                "media_root": media_root,
                "media_manifest_sha256": "a" * 64,
                "snapshot": snapshot,
                "materialization": materialization,
                "materialization_manifest_sha256": "b" * 64,
                "receipt": {
                    "snapshot": {
                        "artifact_id": "pc-local-full-synthetic",
                        "manifest_sha256": "c" * 64,
                    },
                    "materialization": {
                        "artifact_id": "pc-local-full-synthetic",
                    },
                },
                "dispositions": [source],
                "physical_records": [upstream],
                "coverage": {
                    "databases": [
                        {
                            "relative_path": "a.db",
                            "status": "materialized",
                        }
                    ]
                },
            }
            with mock.patch(
                "wechat_archive.analysis.media_characterization."
                "_load_context",
                return_value=context,
            ):
                artifact = publish_media_characterization(
                    media_root,
                    root / "native",
                    root / "topology",
                    root / "locks",
                    root / "snapshots",
                    root / "materializations",
                    root / "schemas",
                    derived,
                    code_commit="1" * 40,
                    runtime_root=runtime,
                    operation_id="media-r1-synthetic",
                    clock=lambda: "2026-07-27T00:00:00+00:00",
                )
                evidence = verify_media_characterization(
                    artifact,
                    root / "media",
                    root / "native",
                    root / "topology",
                    root / "locks",
                    root / "snapshots",
                    root / "materializations",
                    root / "schemas",
                )
            self.assertEqual(evidence["verifier_conclusion"], "success")
            self.assertEqual(evidence["physical_image_count"], 1)
            self.assertEqual(evidence["database_blob_count"], 1)
            self.assertEqual(
                evidence["decoded_database_blob_image_count"],
                1,
            )

            with (
                (artifact / "physical-image-results.jsonl").open("ab")
                as output
            ):
                output.write(b"\n")
            with self.assertRaises(RealDiscoveryError):
                verify_media_characterization(
                    artifact,
                    root / "media",
                    root / "native",
                    root / "topology",
                    root / "locks",
                    root / "snapshots",
                    root / "materializations",
                    root / "schemas",
                )


if __name__ == "__main__":
    unittest.main()
