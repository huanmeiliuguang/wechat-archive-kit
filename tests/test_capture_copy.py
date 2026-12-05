from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from wechat_archive.capture.copy import (
    build_source_inventory,
    capture_inventory_payload,
    copy_manifest_payload,
)
from wechat_archive.capture.manifest import CaptureError, build_manifest


class ManifestCopyTests(unittest.TestCase):
    def test_resume_skips_verified_and_rebuilds_corrupt_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            destination = root / "destination"
            parts = root / "parts"
            source.mkdir()
            destination.mkdir()
            parts.mkdir()
            (source / "nested").mkdir()
            (source / "stable.bin").write_bytes(b"stable")
            (source / "nested" / "repair.bin").write_bytes(b"correct")
            (source / "name.part").write_bytes(b"real-source-file")
            manifest = build_manifest(source)

            (destination / "stable.bin").write_bytes(b"stable")
            stable_record = next(
                item for item in manifest["files"] if item["path"] == "stable.bin"
            )
            os.utime(
                destination / "stable.bin",
                ns=(stable_record["mtime_ns"], stable_record["mtime_ns"]),
            )
            (destination / "nested").mkdir()
            (destination / "nested" / "repair.bin").write_bytes(b"corrupt")

            stats = copy_manifest_payload(
                source,
                destination,
                parts,
                manifest,
                chunk_size=3,
            )

            self.assertEqual(stats.skipped_files, 1)
            self.assertEqual(stats.copied_files, 2)
            self.assertEqual(build_manifest(destination), manifest)
            self.assertEqual(list(parts.iterdir()), [])

    def test_source_change_after_manifest_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            destination = root / "destination"
            parts = root / "parts"
            source.mkdir()
            destination.mkdir()
            parts.mkdir()
            payload = source / "payload.bin"
            payload.write_bytes(b"before")
            manifest = build_manifest(source)
            payload.write_bytes(b"after-change")

            with self.assertRaisesRegex(CaptureError, "source changed"):
                copy_manifest_payload(
                    source,
                    destination,
                    parts,
                    manifest,
                )

    def test_manifest_round_trip_is_json_stable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            source.mkdir()
            (source / "payload.bin").write_bytes(b"payload")
            manifest = build_manifest(source)
            encoded = json.dumps(
                manifest,
                ensure_ascii=True,
                sort_keys=True,
                separators=(",", ":"),
            )
            self.assertEqual(json.loads(encoded), manifest)


class StreamingCaptureTests(unittest.TestCase):
    def _roots(self, root: Path) -> tuple[Path, Path, Path]:
        source = root / "source"
        destination = root / "destination"
        journal = root / "capture-journal.jsonl"
        source.mkdir()
        destination.mkdir()
        return source, destination, journal

    def test_first_capture_hashes_while_copying(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source, destination, journal = self._roots(Path(temporary))
            (source / "nested").mkdir()
            (source / "nested" / "a.bin").write_bytes(b"alpha")
            (source / "b.bin").write_bytes(b"beta")
            inventory = build_source_inventory(source)

            manifest, stats = capture_inventory_payload(
                source,
                destination,
                journal,
                inventory,
                chunk_size=2,
            )

            self.assertEqual(stats.copied_files, 2)
            self.assertEqual(stats.skipped_files, 0)
            self.assertEqual(build_manifest(destination), manifest)
            records = [
                json.loads(line)
                for line in journal.read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(len(records), 2)

    def test_resume_skips_only_journaled_verified_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source, destination, journal = self._roots(Path(temporary))
            (source / "payload.bin").write_bytes(b"payload")
            inventory = build_source_inventory(source)
            capture_inventory_payload(source, destination, journal, inventory)

            _manifest, stats = capture_inventory_payload(
                source,
                destination,
                journal,
                inventory,
            )

            self.assertEqual(stats.skipped_files, 1)
            self.assertEqual(stats.copied_files, 0)

    def test_corrupt_destination_is_rebuilt_on_resume(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source, destination, journal = self._roots(Path(temporary))
            (source / "payload.bin").write_bytes(b"correct")
            inventory = build_source_inventory(source)
            capture_inventory_payload(source, destination, journal, inventory)
            (destination / "payload.bin").write_bytes(b"corrupt")

            _manifest, stats = capture_inventory_payload(
                source,
                destination,
                journal,
                inventory,
            )

            self.assertEqual(stats.copied_files, 1)
            self.assertEqual((destination / "payload.bin").read_bytes(), b"correct")

    def test_unjournaled_destination_is_rebuilt(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source, destination, journal = self._roots(Path(temporary))
            (source / "payload.bin").write_bytes(b"same")
            inventory = build_source_inventory(source)
            (destination / "payload.bin").write_bytes(b"same")
            source_record = inventory["files"][0]
            os.utime(
                destination / "payload.bin",
                ns=(source_record["mtime_ns"], source_record["mtime_ns"]),
            )

            _manifest, stats = capture_inventory_payload(
                source,
                destination,
                journal,
                inventory,
            )

            self.assertEqual(stats.copied_files, 1)
            self.assertEqual(stats.skipped_files, 0)

    def test_truncated_journal_tail_is_repaired_before_append(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source, destination, journal = self._roots(Path(temporary))
            (source / "a.bin").write_bytes(b"a")
            (source / "b.bin").write_bytes(b"b")
            inventory = build_source_inventory(source)
            capture_inventory_payload(source, destination, journal, inventory)
            with journal.open("ab") as output:
                output.write(b'{"path":"broken')
                output.flush()
                os.fsync(output.fileno())
            (destination / "b.bin").write_bytes(b"damaged")

            capture_inventory_payload(source, destination, journal, inventory)

            raw = journal.read_bytes()
            self.assertTrue(raw.endswith(b"\n"))
            records = [
                json.loads(line)
                for line in raw.decode("utf-8").splitlines()
            ]
            self.assertEqual(records[-1]["path"], "b.bin")

    def test_source_metadata_change_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source, destination, journal = self._roots(Path(temporary))
            payload = source / "payload.bin"
            payload.write_bytes(b"before")
            inventory = build_source_inventory(source)
            payload.write_bytes(b"after")

            with self.assertRaisesRegex(CaptureError, "source changed"):
                capture_inventory_payload(
                    source,
                    destination,
                    journal,
                    inventory,
                )


if __name__ == "__main__":
    unittest.main()
