from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass
from pathlib import PureWindowsPath
from string import hexdigits

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


PAGE_SIZE = 4096
SALT_SIZE = 16
IV_SIZE = 16
HMAC_SIZE = 20
RESERVE_SIZE = 48
KDF_ITERATIONS = 64_000
HMAC_KDF_ITERATIONS = 2
HMAC_SALT_MASK = 0x3A
AES_BLOCK_SIZE = 16


class LegacyFormatError(ValueError):
    """Raised when data violates the historical candidate profile."""


def normalize_legacy_passphrase(passphrase: str | bytes) -> bytes:
    encoded = passphrase.encode("ascii") if isinstance(passphrase, str) else passphrase
    if len(encoded) != 32:
        raise LegacyFormatError("historical passphrase must be exactly 32 ASCII bytes")
    try:
        text = encoded.decode("ascii")
    except UnicodeDecodeError as exc:
        raise LegacyFormatError("historical passphrase must be ASCII") from exc
    if any(character not in hexdigits for character in text):
        raise LegacyFormatError("historical passphrase must contain only hex characters")
    return encoded


def derive_legacy_page_keys(passphrase: str | bytes, salt: bytes) -> tuple[bytes, bytes]:
    normalized = normalize_legacy_passphrase(passphrase)
    if len(salt) != SALT_SIZE:
        raise LegacyFormatError("SQLCipher salt must be 16 bytes")

    page_key = hashlib.pbkdf2_hmac(
        "sha1",
        normalized,
        salt,
        KDF_ITERATIONS,
        dklen=32,
    )
    mac_salt = bytes(value ^ HMAC_SALT_MASK for value in salt)
    hmac_key = hashlib.pbkdf2_hmac(
        "sha1",
        page_key,
        mac_salt,
        HMAC_KDF_ITERATIONS,
        dklen=32,
    )
    return page_key, hmac_key


def validate_legacy_page1_hmac(page: bytes, passphrase: str | bytes) -> bool:
    if len(page) != PAGE_SIZE:
        raise LegacyFormatError("first page must be exactly 4096 bytes")

    salt = page[:SALT_SIZE]
    body = page[SALT_SIZE:]
    ciphertext_size = len(body) - RESERVE_SIZE
    mac_start = ciphertext_size + IV_SIZE
    stored_hmac = body[mac_start : mac_start + HMAC_SIZE]

    _, hmac_key = derive_legacy_page_keys(passphrase, salt)
    calculated = hmac.new(
        hmac_key,
        body[:mac_start] + struct.pack("<I", 1),
        hashlib.sha1,
    ).digest()
    return hmac.compare_digest(calculated, stored_hmac)


def decrypt_legacy_segment(
    ciphertext: bytes,
    passphrase: str | bytes,
    *,
    final_segment: bool,
) -> bytes:
    normalized = normalize_legacy_passphrase(passphrase)
    if not ciphertext or len(ciphertext) % AES_BLOCK_SIZE:
        raise LegacyFormatError("ciphertext must be a non-empty multiple of 16 bytes")

    decryptor = Cipher(algorithms.AES(normalized[:16]), modes.ECB()).decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    if not final_segment:
        return plaintext

    unpadder = padding.PKCS7(AES_BLOCK_SIZE * 8).unpadder()
    try:
        return unpadder.update(plaintext) + unpadder.finalize()
    except ValueError as exc:
        raise LegacyFormatError("invalid PKCS#7 padding") from exc


@dataclass(frozen=True)
class MediaSegment:
    file_name: str
    source_offset: int
    length: int
    inner_offset: int
    total_length: int


def _validate_relative_windows_path(file_name: str) -> None:
    if not file_name or "\x00" in file_name or ":" in file_name:
        raise LegacyFormatError(f"segment path is not a safe file name: {file_name}")
    path = PureWindowsPath(file_name)
    raw_parts = file_name.replace("/", "\\").split("\\")
    if (
        str(path) == "."
        or path.is_absolute()
        or path.drive
        or path.root
        or ".." in path.parts
        or any(
            part in {"", ".", ".."}
            or part.rstrip(" .") != part
            or PureWindowsPath(part).is_reserved()
            for part in raw_parts
        )
    ):
        raise LegacyFormatError(f"segment path escapes snapshot root: {file_name}")


def validate_legacy_media_layout(
    segments: list[MediaSegment],
    *,
    max_total_length: int,
) -> tuple[MediaSegment, ...]:
    if not segments:
        raise LegacyFormatError("media must contain at least one segment")

    totals = {segment.total_length for segment in segments}
    if len(totals) != 1:
        raise LegacyFormatError("segments disagree on TotalLen")
    total_length = totals.pop()
    if total_length <= 0 or total_length > max_total_length:
        raise LegacyFormatError("TotalLen is outside the allowed range")

    ordered = tuple(sorted(segments, key=lambda segment: segment.inner_offset))
    cursor = 0
    for segment in ordered:
        _validate_relative_windows_path(segment.file_name)
        if segment.source_offset < 0:
            raise LegacyFormatError("source offset must not be negative")
        if segment.length <= 0:
            raise LegacyFormatError("segment length must be positive")
        if segment.length % AES_BLOCK_SIZE:
            raise LegacyFormatError("encrypted segment length must be block aligned")
        if segment.inner_offset != cursor:
            relationship = "overlap" if segment.inner_offset < cursor else "hole"
            raise LegacyFormatError(f"media contains a {relationship} at offset {cursor}")
        cursor += segment.length
        if cursor > total_length:
            raise LegacyFormatError("segments extend beyond TotalLen")

    if cursor != total_length:
        raise LegacyFormatError("segments do not cover TotalLen")
    return ordered
