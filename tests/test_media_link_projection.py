import hashlib
import os
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from PIL import Image

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    build_and_verify_staging_manifest,
    publish_staging_directory,
    write_json,
)
from wechat_archive.query.media_link_projection import (
    MEDIA_LINK_CONTRACT,
    _RateLimiter,
    _decode_source,
    build_media_link_database,
    detect_image_encoding,
    extract_locator_token,
    resolve_media_object,
)


class MediaLinkProjectionTests(unittest.TestCase):
    def test_locator_and_image_encoding_are_evidence_bounded(self) -> None:
        token = b"a" * 32
        self.assertEqual(extract_locator_token(b"x:" + token + b";"), "a" * 32)
        self.assertIsNone(extract_locator_token(b"missing"))
        self.assertIsNone(
            extract_locator_token(token + b":" + b"b" * 32)
        )
        self.assertEqual(
            detect_image_encoding(b"\xff\xd8\xffpayload"),
            ("jpeg", 0),
        )
        key = 0x5A
        encoded = bytes(
            value ^ key for value in b"\x89PNG\r\n\x1a\npayload"
        )
        self.assertEqual(detect_image_encoding(encoded), ("png", key))
        self.assertEqual(
            detect_image_encoding(b"\x07\x08V2\x08\x07payload"),
            ("v4_container", 0),
        )
        self.assertIsNone(detect_image_encoding(b"opaque"))

    def test_exact_chain_and_h_suffix_candidate_are_separate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            semantic = root / "semantic.sqlite"
            connection = sqlite3.connect(semantic)
            connection.executescript(
                """
                CREATE TABLE message_resource_links(
                    snapshot_local_message_id TEXT,
                    resource_occurrence_id TEXT,
                    match_basis TEXT
                );
                CREATE TABLE resource_messages(
                    occurrence_id TEXT,
                    message_id INTEGER
                );
                INSERT INTO message_resource_links VALUES
                    ('message-1','resource-1','exact'),
                    ('message-2','resource-2','exact');
                INSERT INTO resource_messages VALUES
                    ('resource-1',1),('resource-2',2);
                """
            )
            connection.commit()
            connection.close()

            resource = root / "resource.sqlite"
            connection = sqlite3.connect(resource)
            connection.executescript(
                """
                CREATE TABLE MessageResourceInfo(
                    message_id INTEGER PRIMARY KEY,
                    packed_info BLOB
                );
                INSERT INTO MessageResourceInfo VALUES(2,NULL);
                """
            )
            connection.execute(
                "INSERT INTO MessageResourceInfo VALUES(1,?)",
                (b"x:" + b"a" * 32 + b";",),
            )
            connection.commit()
            connection.close()

            hardlink = root / "hardlink.sqlite"
            connection = sqlite3.connect(hardlink)
            connection.executescript(
                """
                CREATE TABLE image_hardlink_info_v4(
                    file_name TEXT,
                    type INTEGER
                );
                INSERT INTO image_hardlink_info_v4
                VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.dat',2);
                """
            )
            connection.commit()
            connection.close()

            records = [
                {
                    "path": (
                        "source/account-1/msg/attach/redacted/"
                        "2026-01/Img/"
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.dat"
                    ),
                    "size": 10,
                    "mtime_ns": 1,
                    "sha256": "1" * 64,
                },
                {
                    "path": (
                        "source/account-1/msg/attach/redacted/"
                        "2026-01/Img/"
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_h.dat"
                    ),
                    "size": 20,
                    "mtime_ns": 2,
                    "sha256": "2" * 64,
                },
            ]
            output = root / "projection.sqlite"
            summary, source_records = build_media_link_database(
                semantic_database=semantic,
                message_resource_database=resource,
                hardlink_database=hardlink,
                snapshot_id="snapshot-1",
                snapshot_records=records,
                output_database=output,
                metadata={"contract": "test"},
            )
            self.assertEqual(summary["exact_file_link_count"], 1)
            self.assertEqual(summary["related_variant_candidate_count"], 1)
            self.assertEqual(
                summary["association_status_counts"],
                {
                    "exact_snapshot_file_link": 1,
                    "locator_token_unavailable": 1,
                },
            )
            self.assertEqual(len(source_records), 2)
            raw = output.read_bytes()
            self.assertNotIn(b"source/account-1", raw)
            self.assertNotIn(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.dat", raw)

    def test_decoder_verifies_full_source_hash_and_dimensions(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            plain = root / "plain.png"
            Image.new("RGB", (3, 2), "red").save(plain)
            decoded = plain.read_bytes()
            key = 0x37
            encoded = bytes(value ^ key for value in decoded)
            source = root / "source.dat"
            source.write_bytes(encoded)
            record = {
                "path": "source.dat",
                "size": len(encoded),
                "mtime_ns": source.stat().st_mtime_ns,
                "sha256": hashlib.sha256(encoded).hexdigest(),
            }
            evidence = _decode_source(
                snapshot_root=root,
                record=record,
                temporary=root / "decoded.tmp",
                limiter=_RateLimiter(None),
            )
            self.assertEqual(evidence["decode_state"], "decoded_static_image")
            self.assertEqual((evidence["width"], evidence["height"]), (3, 2))
            self.assertEqual(evidence["xor_key"], key)
            record["sha256"] = "0" * 64
            with self.assertRaisesRegex(
                RealDiscoveryError,
                "Manifest",
            ):
                _decode_source(
                    snapshot_root=root,
                    record=record,
                    temporary=root / "tampered.tmp",
                    limiter=_RateLimiter(None),
                )

    def test_decoder_supports_v4_container(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            plain = root / "plain.png"
            Image.new("RGB", (4, 3), "green").save(plain)
            decoded = plain.read_bytes()

            # Pack synthetic v4 container with synthetic test keys
            aes_key = b"0123456789abcdef"
            xor_key = 0x5A
            v2_magic = b"\x07\x08V2\x08\x07"

            # 16-byte head for AES
            aes_size = 16
            head = decoded[:aes_size]
            cipher = Cipher(algorithms.AES(aes_key), modes.ECB())
            enc_head = cipher.encryptor().update(head)

            # tail for XOR
            xor_size = 8
            mid = decoded[aes_size:-xor_size]
            tail = decoded[-xor_size:]
            enc_tail = bytes(b ^ xor_key for b in tail)

            v4_header = struct.pack("<6sLLx", v2_magic, aes_size, xor_size)
            v4_payload = v4_header + enc_head + mid + enc_tail

            source = root / "v4_source.dat"
            source.write_bytes(v4_payload)
            record = {
                "path": "v4_source.dat",
                "size": len(v4_payload),
                "mtime_ns": source.stat().st_mtime_ns,
                "sha256": hashlib.sha256(v4_payload).hexdigest(),
            }
            with mock.patch.dict(
                os.environ,
                {
                    "WECHAT_ARCHIVE_IMAGE_AES_KEY": aes_key.decode("ascii"),
                    "WECHAT_ARCHIVE_IMAGE_XOR_KEY": str(xor_key),
                },
            ):
                evidence = _decode_source(
                    snapshot_root=root,
                    record=record,
                    temporary=root / "decoded_v4.tmp",
                    limiter=_RateLimiter(None),
                )
            self.assertEqual(evidence["decode_state"], "decoded_static_image")
            self.assertEqual((evidence["width"], evidence["height"]), (4, 3))
            self.assertEqual(evidence["encoded_format"], "png")
            self.assertEqual(evidence["xor_key"], xor_key)

            # Without explicit key configuration, decoder reports unconfigured cleanly
            clean_env = {
                k: v
                for k, v in os.environ.items()
                if k not in ("WECHAT_ARCHIVE_IMAGE_AES_KEY", "WECHAT_ARCHIVE_IMAGE_XOR_KEY")
            }
            with mock.patch.dict(os.environ, clean_env, clear=True):
                unconfigured = _decode_source(
                    snapshot_root=root,
                    record=record,
                    temporary=root / "decoded_v4_unconfigured.tmp",
                    limiter=_RateLimiter(None),
                )
            self.assertEqual(unconfigured["decode_state"], "v4_key_unconfigured")

    def test_published_object_tamper_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            staging = root / "staging"
            staging.mkdir()
            artifact_id = "media-link-projection-synthetic"
            database = staging / "media-links.sqlite"
            connection = sqlite3.connect(database)
            connection.executescript(
                """
                CREATE TABLE source_files(
                    decoded_sha256 TEXT,
                    decoded_size INTEGER,
                    width INTEGER,
                    height INTEGER,
                    encoded_format TEXT,
                    decode_state TEXT
                );
                """
            )
            image_path = root / "image.png"
            Image.new("RGB", (2, 2), "blue").save(image_path)
            content = image_path.read_bytes()
            digest = hashlib.sha256(content).hexdigest()
            destination = staging / "objects" / digest[:2] / digest
            destination.parent.mkdir(parents=True)
            destination.write_bytes(content)
            connection.execute(
                "INSERT INTO source_files VALUES(?,?,?,?,?,?)",
                (digest, len(content), 2, 2, "png", "decoded_static_image"),
            )
            connection.commit()
            connection.close()
            write_json(
                staging / "media-link-contract.json",
                {
                    "media_link_contract": MEDIA_LINK_CONTRACT,
                    "video_payload_read": False,
                    "original_role_verified": False,
                },
            )
            write_json(
                staging / "media-link-summary.json",
                {
                    "artifact_id": artifact_id,
                    "media_link_contract": MEDIA_LINK_CONTRACT,
                },
            )
            manifest = build_and_verify_staging_manifest(staging)
            artifact = publish_staging_directory(
                staging,
                root / artifact_id,
                manifest_sha256=manifest,
            )
            resolved, content_type = resolve_media_object(artifact, digest)
            self.assertEqual(content_type, "image/png")
            self.assertEqual(resolved.read_bytes(), content)
            tampered = bytearray(content)
            tampered[-1] ^= 1
            resolved.write_bytes(tampered)
            with self.assertRaisesRegex(
                RealDiscoveryError,
                "Manifest",
            ):
                resolve_media_object(artifact, digest)


if __name__ == "__main__":
    unittest.main()
