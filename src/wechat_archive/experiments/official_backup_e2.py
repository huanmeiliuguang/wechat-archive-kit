"""Synthetic-first DB locator candidate selection for official backup E2."""

from __future__ import annotations

import hashlib
import re
import sqlite3
from dataclasses import dataclass
from typing import Any

from sqlcipher3 import dbapi2 as sqlcipher

from wechat_archive.experiments.official_backup_e1 import (
    AES_BLOCK_SIZE,
    MAX_TEXT_CIPHERTEXT_BYTES,
)


TEXT_CONTAINER_PATTERN = re.compile(r"^BAK_[0-9]+_TEXT$")
MAX_CONTAINER_NAME_LENGTH = 128
SQLITE_MAX_INTEGER = (1 << 63) - 1

TEXT_EXTENT_SELECTOR_SQL = (
    "SELECT DISTINCT ms.OffSet,ms.Length,ms.FilePath "
    "FROM MsgSegments AS ms "
    "WHERE typeof(ms.OffSet)='integer' "
    "AND typeof(ms.Length)='integer' "
    "AND typeof(ms.FilePath)='text' "
    "AND ms.OffSet>=0 "
    "AND ms.Length BETWEEN 16 AND ? "
    "AND (ms.Length % 16)=0 "
    "AND ms.OffSet<=?-ms.Length "
    "AND instr(ms.FilePath,char(0))=0 "
    "AND length(ms.FilePath) BETWEEN 10 AND ? "
    "AND substr(ms.FilePath,1,4)='BAK_' "
    "AND substr(ms.FilePath,-5)='_TEXT' "
    "AND substr(ms.FilePath,5,length(ms.FilePath)-9)<>'' "
    "AND substr(ms.FilePath,5,length(ms.FilePath)-9) "
    "NOT GLOB '*[^0-9]*' "
    "ORDER BY ms.Length,ms.FilePath COLLATE BINARY,ms.OffSet "
    "LIMIT 1"
)
TEXT_EXTENT_SELECTOR_SHA256 = hashlib.sha256(
    TEXT_EXTENT_SELECTOR_SQL.encode("utf-8")
).hexdigest()


class OfficialBackupE2Error(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


@dataclass(frozen=True)
class TextExtent:
    container: str
    offset: int
    length: int

    def private_record(self) -> dict[str, int | str]:
        return {
            "container": self.container,
            "length": self.length,
            "offset": self.offset,
        }


def _checked_integer(
    value: Any,
    *,
    field: str,
    minimum: int,
    maximum: int | None = None,
) -> int:
    if (
        type(value) is not int
        or value < minimum
        or (maximum is not None and value > maximum)
    ):
        raise OfficialBackupE2Error(
            "text_extent_contract_invalid",
            f"official backup E2 {field} 合同无效",
        )
    return value


def select_text_extent(connection: Any) -> TextExtent:
    """Select one locator-shaped TEXT candidate without semantic identifiers."""

    try:
        row = connection.execute(
            TEXT_EXTENT_SELECTOR_SQL,
            (
                MAX_TEXT_CIPHERTEXT_BYTES,
                SQLITE_MAX_INTEGER,
                MAX_CONTAINER_NAME_LENGTH,
            ),
        ).fetchone()
    except (sqlcipher.DatabaseError, sqlite3.DatabaseError) as exc:
        raise OfficialBackupE2Error(
            "text_extent_query_failed",
            "official backup E2 TEXT extent 查询失败",
        ) from exc
    if row is None or len(row) != 3:
        raise OfficialBackupE2Error(
            "text_extent_unavailable",
            "没有满足 E2 metadata 合同的 TEXT extent candidate",
        )
    length = _checked_integer(
        row[1],
        field="TEXT length",
        minimum=AES_BLOCK_SIZE,
        maximum=MAX_TEXT_CIPHERTEXT_BYTES,
    )
    offset = _checked_integer(
        row[0],
        field="TEXT offset",
        minimum=0,
        maximum=SQLITE_MAX_INTEGER - length,
    )
    if length % AES_BLOCK_SIZE:
        raise OfficialBackupE2Error(
            "text_extent_contract_invalid",
            "official backup E2 TEXT length 未按 AES block 对齐",
        )
    container = row[2]
    if (
        not isinstance(container, str)
        or len(container) > MAX_CONTAINER_NAME_LENGTH
        or TEXT_CONTAINER_PATTERN.fullmatch(container) is None
    ):
        raise OfficialBackupE2Error(
            "text_extent_contract_invalid",
            "official backup E2 TEXT container 合同无效",
        )
    return TextExtent(
        container=container,
        offset=offset,
        length=length,
    )
