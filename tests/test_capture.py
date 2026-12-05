from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wechat_archive.capture.manifest import (
    CaptureError,
    build_manifest,
    hash_stable_file,
)
from wechat_archive.capture.publish import publish_staging


def write_manifest(staging: Path) -> str:
    manifest_bytes = json.dumps(
        build_manifest(staging),
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    (staging / "manifest.json").write_bytes(manifest_bytes)
    return hashlib.sha256(manifest_bytes).hexdigest()


class ManifestTests(unittest.TestCase):
    def test_build_manifest_is_sorted_and_hashed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "nested").mkdir()
            (root / "z.txt").write_bytes(b"z")
            (root / "nested" / "a.bin").write_bytes(b"alpha")

            manifest = build_manifest(root)

            self.assertEqual(manifest["file_count"], 2)
            self.assertEqual(manifest["total_size"], 6)
            self.assertEqual(
                [record["path"] for record in manifest["files"]],
                ["nested/a.bin", "z.txt"],
            )
            self.assertEqual(
                manifest["files"][0]["sha256"],
                hashlib.sha256(b"alpha").hexdigest(),
            )

    def test_build_manifest_rejects_directory_changes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "first.bin").write_bytes(b"first")

            def mutate_after_hash(path: Path, **kwargs: object) -> dict[str, object]:
                record = hash_stable_file(path, **kwargs)
                (root / "appeared.bin").write_bytes(b"late")
                return record

            with mock.patch(
                "wechat_archive.capture.manifest.hash_stable_file",
                side_effect=mutate_after_hash,
            ):
                with self.assertRaisesRegex(CaptureError, "directory changed"):
                    build_manifest(root)


class PublishTests(unittest.TestCase):
    def test_publish_writes_complete_before_directory_rename(self) -> None:
        for resume in (False, True):
            with self.subTest(resume=resume):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    staging_root = root / "staging"
                    staging = staging_root / "staging-run"
                    snapshots = root / "snapshots"
                    staging.mkdir(parents=True)
                    snapshots.mkdir()
                    (staging / "payload.bin").write_bytes(b"synthetic")
                    manifest_hash = write_manifest(staging)
                    if resume:
                        (staging / "COMPLETE").write_text(
                            json.dumps(
                                {
                                    "schema_version": 1,
                                    "manifest_sha256": manifest_hash,
                                },
                                ensure_ascii=True,
                                sort_keys=True,
                            )
                            + "\n",
                            encoding="utf-8",
                        )

                    for unsafe_id in ("CON", "snapshot."):
                        with self.assertRaises(CaptureError):
                            publish_staging(
                                staging,
                                snapshots,
                                snapshot_id=unsafe_id,
                                manifest_sha256=manifest_hash,
                            )

                    published = publish_staging(
                        staging,
                        snapshots,
                        snapshot_id="synthetic-001",
                        manifest_sha256=manifest_hash,
                    )

                    self.assertFalse(staging.exists())
                    self.assertEqual(published, snapshots / "synthetic-001")
                    marker = json.loads(
                        (published / "COMPLETE").read_text(encoding="utf-8")
                    )
                    self.assertEqual(marker["manifest_sha256"], manifest_hash)

    def test_publish_rejects_wrong_manifest_hash(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            staging_root = root / "staging"
            staging = staging_root / "staging-run"
            snapshots = root / "snapshots"
            staging.mkdir(parents=True)
            snapshots.mkdir()
            write_manifest(staging)

            with self.assertRaises(CaptureError):
                publish_staging(
                    staging,
                    snapshots,
                    snapshot_id="synthetic-001",
                    manifest_sha256="0" * 64,
                )

            self.assertTrue(staging.exists())
            self.assertFalse((staging / "COMPLETE").exists())

    def test_publish_rejects_external_staging_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "staging").mkdir()
            snapshots = root / "snapshots"
            snapshots.mkdir()
            external = root / "official-source"
            external.mkdir()
            manifest_hash = write_manifest(external)

            with self.assertRaisesRegex(CaptureError, "direct child"):
                publish_staging(
                    external,
                    snapshots,
                    snapshot_id="synthetic-001",
                    manifest_sha256=manifest_hash,
                )

            self.assertTrue(external.exists())
            self.assertFalse((external / "COMPLETE").exists())

    def test_publish_rejects_unlisted_or_changed_payload(self) -> None:
        for mutation in ("extra", "changed", "missing"):
            with self.subTest(mutation=mutation):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    staging = root / "staging" / "staging-run"
                    snapshots = root / "snapshots"
                    staging.mkdir(parents=True)
                    snapshots.mkdir()
                    payload = staging / "payload.bin"
                    payload.write_bytes(b"before")
                    manifest_hash = write_manifest(staging)
                    if mutation == "extra":
                        (staging / "extra.bin").write_bytes(b"extra")
                    elif mutation == "changed":
                        payload.write_bytes(b"after")
                    else:
                        payload.unlink()

                    with self.assertRaisesRegex(CaptureError, "manifest"):
                        publish_staging(
                            staging,
                            snapshots,
                            snapshot_id="synthetic-001",
                            manifest_sha256=manifest_hash,
                        )

                    self.assertTrue(staging.exists())
                    self.assertFalse((staging / "COMPLETE").exists())


if __name__ == "__main__":
    unittest.main()
