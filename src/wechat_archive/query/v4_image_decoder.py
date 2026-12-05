"""WeChat 4.x V2/V4 Media Image Decoder.

Clean-room implementation for decoding WeChat 4.x .dat image files
using the V2 container format (signature b"\\x07\\x08V2\\x08\\x07").
Combines AES-128-ECB header decryption with trailing XOR decryption.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Tuple
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

V1_MAGIC = b"\x07\x08V1\x08\x07"
V2_MAGIC = b"\x07\x08V2\x08\x07"
KNOWN_MAGICS = (V2_MAGIC, V1_MAGIC)
HEADER_SIZE = 0x0F  # 15 bytes
SIGNATURE_FMT = "<6sLLx"
DEFAULT_V4_IMAGE_AES_KEY: bytes | None = None
DEFAULT_V4_IMAGE_XOR_KEY: int | None = None


def is_v4_dat_header(header: bytes) -> bool:
    """Check if header starts with WeChat 4.x V1 or V2 container magic."""
    if len(header) < 6:
        return False
    return any(header.startswith(m) for m in KNOWN_MAGICS)


def detect_image_format(payload: bytes) -> str:
    """Detect image format from payload magic header."""
    if payload.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if payload.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if payload.startswith(b"RIFF") and len(payload) >= 12 and payload[8:12] == b"WEBP":
        return "webp"
    if payload.startswith(b"GIF87a") or payload.startswith(b"GIF89a"):
        return "gif"
    if payload.startswith(b"BM"):
        return "bmp"
    if len(payload) >= 12 and payload[4:8] == b"ftyp" and payload[8:12] in (b"heic", b"heix", b"mif1", b"msf1"):
        return "heic"
    if payload.startswith((b"wxgf", b"WXGF")):
        return "wxgf"
    return "unknown"


def decode_v4_image_bytes(
    data: bytes,
    aes_key: bytes | str | None = None,
    xor_key: int | None = None,
) -> Tuple[bytes, str]:
    """Decode raw bytes of a WeChat 4.x V1/V2 .dat file.

    Args:
        data: Raw content of the .dat file.
        aes_key: 16-byte AES key (bytes or ascii string).
        xor_key: Integer 0..255 for trailing XOR byte.

    Returns:
        (decoded_bytes, detected_format_lower)
    """
    if len(data) < HEADER_SIZE:
        raise ValueError(f"Data smaller than V4 header size (15 bytes, got {len(data)})")

    header, rest = data[:HEADER_SIZE], data[HEADER_SIZE:]
    signature, aes_size, xor_size = struct.unpack(SIGNATURE_FMT, header)

    if signature not in KNOWN_MAGICS:
        raise ValueError(f"Invalid V4 signature: {signature!r}")

    if aes_key is None:
        if DEFAULT_V4_IMAGE_AES_KEY is None:
            raise ValueError("v4_image_key_unconfigured")
        aes_key_bytes = DEFAULT_V4_IMAGE_AES_KEY
    elif isinstance(aes_key, str):
        aes_key_bytes = aes_key.encode("ascii")
    else:
        aes_key_bytes = bytes(aes_key)

    if xor_key is None:
        if DEFAULT_V4_IMAGE_XOR_KEY is None:
            raise ValueError("v4_image_key_unconfigured")
        xor_key = DEFAULT_V4_IMAGE_XOR_KEY

    if len(aes_key_bytes) != 16 or not 0 <= xor_key <= 255:
        raise ValueError("invalid_image_key_shape")

    # Handle potential 16-byte PKCS7 block alignment for AES ciphertext
    aligned_aes_size = aes_size if aes_size % 16 == 0 else aes_size + (16 - (aes_size % 16))
    use_aligned = len(rest) >= aligned_aes_size and aligned_aes_size > aes_size
    actual_aes_take = aligned_aes_size if use_aligned else aes_size

    if len(rest) < actual_aes_take:
        raise ValueError(f"Data length {len(rest)} is less than required aes_size {actual_aes_take}")

    # 1. AES-128-ECB Decrypt header portion
    aes_data = rest[:actual_aes_take]
    cipher = Cipher(algorithms.AES(aes_key_bytes[:16]), modes.ECB())
    decryptor = cipher.decryptor()
    decrypted_aes = decryptor.update(aes_data) + decryptor.finalize()
    if use_aligned:
        decrypted_aes = decrypted_aes[:aes_size]

    # 2. Extract Middle Raw and Trailing XOR portion
    remaining = rest[actual_aes_take:]
    if xor_size > len(remaining):
        raise ValueError("truncated_xor_segment")

    if xor_size > 0:
        raw_middle = remaining[:-xor_size]
        xor_part = remaining[-xor_size:]
        decrypted_xor = bytes(b ^ xor_key for b in xor_part)
    else:
        raw_middle = remaining
        decrypted_xor = b""

    final_payload = decrypted_aes + raw_middle + decrypted_xor
    fmt = detect_image_format(final_payload)
    return final_payload, fmt


def decode_v4_image_file(
    file_path: Path | str,
    aes_key: bytes | str,
    xor_key: int,
) -> Tuple[bytes, str]:
    """Decode a WeChat 4.x .dat file from a file path."""
    with open(file_path, "rb") as f:
        raw = f.read()
    return decode_v4_image_bytes(raw, aes_key, xor_key)
