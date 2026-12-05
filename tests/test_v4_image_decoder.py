import struct
import unittest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from wechat_archive.query.v4_image_decoder import (
    V2_MAGIC,
    is_v4_dat_header,
    decode_v4_image_bytes,
)


class V4ImageDecoderTests(unittest.TestCase):
    def setUp(self):
        self.aes_key = b"0123456789abcdef"
        self.xor_key = 0x5A

    def _build_synthetic_v4(
        self,
        plain_head: bytes,
        plain_mid: bytes,
        plain_tail: bytes,
    ) -> bytes:
        # AES-128-ECB encrypt plain_head (pad to 16 bytes multiple if needed)
        aes_size = len(plain_head)
        cipher = Cipher(algorithms.AES(self.aes_key), modes.ECB())
        encryptor = cipher.encryptor()
        aes_cipher = encryptor.update(plain_head) + encryptor.finalize()

        # XOR tail
        xor_size = len(plain_tail)
        xor_cipher = bytes(b ^ self.xor_key for b in plain_tail)

        # Header: signature (6s), aes_size (L), xor_size (L), reserved (x)
        header = struct.pack("<6sLLx", V2_MAGIC, aes_size, xor_size)
        return header + aes_cipher + plain_mid + xor_cipher

    def test_magic_detection(self):
        self.assertTrue(is_v4_dat_header(V2_MAGIC + b"\x00\x00"))
        self.assertFalse(is_v4_dat_header(b"\xff\xd8\xff\xe0"))
        self.assertFalse(is_v4_dat_header(b"short"))

    def test_decode_synthetic_jpeg(self):
        plain_head = b"\xff\xd8\xff\xe0" + b"\x00" * 12  # 16 bytes
        plain_mid = b"middle_raw_payload_data"
        plain_tail = b"tail_payload\xff\xd9"
        expected = plain_head + plain_mid + plain_tail

        v4_bytes = self._build_synthetic_v4(plain_head, plain_mid, plain_tail)
        decoded, fmt = decode_v4_image_bytes(v4_bytes, self.aes_key, self.xor_key)

        self.assertEqual(fmt, "jpeg")
        self.assertEqual(decoded, expected)

    def test_decode_synthetic_png(self):
        plain_head = b"\x89PNG\r\n\x1a\n" + b"\x00" * 8  # 16 bytes
        plain_mid = b"png_payload"
        plain_tail = b"IEND\xaeB`\x82"
        expected = plain_head + plain_mid + plain_tail

        v4_bytes = self._build_synthetic_v4(plain_head, plain_mid, plain_tail)
        decoded, fmt = decode_v4_image_bytes(v4_bytes, self.aes_key, self.xor_key)

        self.assertEqual(fmt, "png")
        self.assertEqual(decoded, expected)

    def test_invalid_signature_raises(self):
        bad_header = struct.pack("<6sLLx", b"BADSIG", 16, 4) + b"\x00" * 20
        with self.assertRaises(ValueError):
            decode_v4_image_bytes(bad_header, self.aes_key, self.xor_key)

    def test_v1_magic_detection_and_decode(self):
        v1_magic = b"\x07\x08V1\x08\x07"
        self.assertTrue(is_v4_dat_header(v1_magic + b"\x00\x00"))

        plain_head = b"\xff\xd8\xff\xe0" + b"\x00" * 12
        plain_mid = b"v1_middle"
        plain_tail = b"v1_tail"

        cipher = Cipher(algorithms.AES(self.aes_key), modes.ECB())
        enc = cipher.encryptor()
        aes_cipher = enc.update(plain_head) + enc.finalize()
        xor_cipher = bytes(b ^ self.xor_key for b in plain_tail)

        header = struct.pack("<6sLLx", v1_magic, len(plain_head), len(plain_tail))
        v1_bytes = header + aes_cipher + plain_mid + xor_cipher

        decoded, fmt = decode_v4_image_bytes(v1_bytes, self.aes_key, self.xor_key)
        self.assertEqual(fmt, "jpeg")
        self.assertEqual(decoded, plain_head + plain_mid + plain_tail)

    def test_bmp_and_heic_detection(self):
        # BMP
        bmp_head = b"BM" + b"\x00" * 14
        v4_bmp = self._build_synthetic_v4(bmp_head, b"bmp_body", b"")
        decoded, fmt = decode_v4_image_bytes(v4_bmp, self.aes_key, self.xor_key)
        self.assertEqual(fmt, "bmp")

        # HEIC
        heic_head = b"\x00\x00\x00\x18ftypheic" + b"\x00" * 4
        v4_heic = self._build_synthetic_v4(heic_head, b"heic_body", b"")
        decoded, fmt = decode_v4_image_bytes(v4_heic, self.aes_key, self.xor_key)
        self.assertEqual(fmt, "heic")

    def test_aligned_aes_size_handling(self):
        # aes_size declared as 10 bytes (unaligned), but 16 bytes stored
        plain_head_full = b"1234567890abcdef"
        cipher = Cipher(algorithms.AES(self.aes_key), modes.ECB())
        enc = cipher.encryptor()
        aes_cipher = enc.update(plain_head_full) + enc.finalize()

        header = struct.pack("<6sLLx", V2_MAGIC, 10, 0)
        v4_bytes = header + aes_cipher
        decoded, _ = decode_v4_image_bytes(v4_bytes, self.aes_key, self.xor_key)
        self.assertEqual(decoded, b"1234567890")


if __name__ == "__main__":
    unittest.main()
