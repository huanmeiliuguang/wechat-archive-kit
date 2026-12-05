"""Derive bounded static cross-references from the pinned Weixin.dll.

This script parses PE metadata directly and never loads or executes the DLL.
It is intentionally narrow: the targets are evidence anchors selected during
the A4 direction review, not a general-purpose disassembler.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from dataclasses import dataclass
from pathlib import Path


EXPECTED_DLL_SHA256 = (
    "260e7b50797fb52ce6d86af215865b54628904fce67cf629c86190f6878111d8"
)
IMAGE_BASE = 0x180000000

TARGETS = {
    "new_backup_key_flag": b"kIsPhoneClientVersionSupportNewBackupKey\x00",
    "old_backup_key_migration": b"_upgradeToV4.kSyncOldBackupKey\x00",
    "cipher_page_size": b"cipher_page_size\x00",
    "pragma_cipher_page_size": b"PRAGMA cipher_page_size = %d;\x00",
    "msg_segments": b"MsgSegments\x00",
    "get_connect_info_response": b"micromsg.GetConnectInfoResponse\x00",
}


@dataclass(frozen=True)
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int

    def contains_file_offset(self, offset: int) -> bool:
        return self.raw_offset <= offset < self.raw_offset + self.raw_size


def u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def parse_pe(data: bytes) -> tuple[int, list[Section]]:
    if len(data) < 0x40:
        raise ValueError("file is too small for a DOS header")
    if data[:2] != b"MZ":
        raise ValueError("invalid DOS header")
    pe_offset = u32(data, 0x3C)
    if pe_offset > len(data) - 24:
        raise ValueError("PE header is outside the file")
    if data[pe_offset : pe_offset + 4] != b"PE\0\0":
        raise ValueError("invalid PE signature")
    machine = u16(data, pe_offset + 4)
    if machine != 0x8664:
        raise ValueError(f"expected x64 PE machine 0x8664, got 0x{machine:04x}")
    section_count = u16(data, pe_offset + 6)
    optional_size = u16(data, pe_offset + 20)
    optional_offset = pe_offset + 24
    if optional_size < 32 or optional_offset + optional_size > len(data):
        raise ValueError("optional header is outside the file")
    if u16(data, optional_offset) != 0x20B:
        raise ValueError("expected PE32+ optional header")
    image_base = u64(data, optional_offset + 24)
    section_offset = optional_offset + optional_size
    if section_offset + section_count * 40 > len(data):
        raise ValueError("section table is outside the file")
    sections = []
    for index in range(section_count):
        offset = section_offset + index * 40
        name = data[offset : offset + 8].split(b"\0", 1)[0].decode("ascii")
        section = Section(
            name=name,
            virtual_size=u32(data, offset + 8),
            virtual_address=u32(data, offset + 12),
            raw_size=u32(data, offset + 16),
            raw_offset=u32(data, offset + 20),
        )
        if section.raw_offset + section.raw_size > len(data):
            raise ValueError(f"section {name} raw range is outside the file")
        sections.append(section)
    return image_base, sections


def file_offset_to_va(
    file_offset: int, image_base: int, sections: list[Section]
) -> int:
    section = next(
        (candidate for candidate in sections if candidate.contains_file_offset(file_offset)),
        None,
    )
    if section is None:
        raise ValueError(f"file offset 0x{file_offset:x} is outside mapped sections")
    return image_base + section.virtual_address + file_offset - section.raw_offset


def find_all(data: bytes, needle: bytes, start: int = 0, end: int | None = None) -> list[int]:
    offsets: list[int] = []
    cursor = start
    boundary = len(data) if end is None else end
    while True:
        found = data.find(needle, cursor, boundary)
        if found < 0:
            return offsets
        offsets.append(found)
        cursor = found + 1


def find_pointer_slots(
    data: bytes,
    target_va: int,
    image_base: int,
    sections: list[Section],
) -> list[dict[str, int | str]]:
    needle = struct.pack("<Q", target_va)
    results = []
    for offset in find_all(data, needle):
        try:
            va = file_offset_to_va(offset, image_base, sections)
        except ValueError:
            continue
        section = next(item for item in sections if item.contains_file_offset(offset))
        results.append({"file_offset": offset, "va": va, "section": section.name})
    return results


def find_rip_relative_refs(
    data: bytes,
    text: Section,
    target_vas: set[int],
    image_base: int,
) -> dict[int, list[int]]:
    """Find common x64 MOV/LEA RIP+disp32 references.

    A REX prefix, opcode 8B/8D, and ModRM mod=00 r/m=101 form the bounded
    seven-byte shape used for the evidence anchors in this binary.
    """

    refs: dict[int, list[int]] = {target: [] for target in target_vas}
    start = text.raw_offset
    end = start + text.raw_size - 6
    for rex in range(0x40, 0x50):
        for opcode in (0x8B, 0x8D):
            prefix = bytes((rex, opcode))
            cursor = start
            while True:
                offset = data.find(prefix, cursor, end)
                if offset < 0:
                    break
                cursor = offset + 1
                modrm = data[offset + 2]
                if modrm & 0xC7 != 0x05:
                    continue
                instruction_va = (
                    image_base + text.virtual_address + offset - text.raw_offset
                )
                displacement = struct.unpack_from("<i", data, offset + 3)[0]
                target = instruction_va + 7 + displacement
                if target in target_vas:
                    refs[target].append(instruction_va)
    return refs


def parse_pdata(
    data: bytes, sections: list[Section], image_base: int
) -> list[tuple[int, int]]:
    pdata_matches = [section for section in sections if section.name == ".pdata"]
    if len(pdata_matches) != 1:
        raise ValueError(f"expected one .pdata section, got {len(pdata_matches)}")
    pdata = pdata_matches[0]
    functions = []
    for offset in range(pdata.raw_offset, pdata.raw_offset + pdata.raw_size - 11, 12):
        begin_rva, end_rva, _ = struct.unpack_from("<III", data, offset)
        if begin_rva and end_rva > begin_rva:
            functions.append((image_base + begin_rva, image_base + end_rva))
    return functions


def function_for(address: int, functions: list[tuple[int, int]]) -> dict[str, int] | None:
    matches = [(begin, end) for begin, end in functions if begin <= address < end]
    if not matches:
        return None
    begin, end = min(matches, key=lambda item: item[1] - item[0])
    return {"start": begin, "end": end, "size": end - begin}


def find_direct_callers(
    data: bytes,
    text: Section,
    target_vas: set[int],
    image_base: int,
    functions: list[tuple[int, int]],
) -> dict[int, list[dict[str, int | dict[str, int] | None]]]:
    callers: dict[int, list[dict[str, int | dict[str, int] | None]]] = {
        target: [] for target in target_vas
    }
    start = text.raw_offset
    end = start + text.raw_size - 4
    cursor = start
    while True:
        offset = data.find(b"\xe8", cursor, end)
        if offset < 0:
            break
        cursor = offset + 1
        instruction_va = image_base + text.virtual_address + offset - text.raw_offset
        displacement = struct.unpack_from("<i", data, offset + 1)[0]
        target = instruction_va + 5 + displacement
        if target in target_vas:
            callers[target].append(
                {
                    "call_va": instruction_va,
                    "caller_function": function_for(instruction_va, functions),
                }
            )
    return callers


def hexify(value: object, key: str | None = None) -> object:
    if isinstance(value, dict):
        return {item_key: hexify(item, item_key) for item_key, item in value.items()}
    if isinstance(value, list):
        return [hexify(item, key) for item in value]
    if isinstance(value, int) and (
        key == "image_base"
        or key == "file_offset"
        or key == "va"
        or key == "instruction_va"
        or key == "call_va"
        or key in {"start", "end", "size"}
    ):
        return f"0x{value:x}"
    return value


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--dll",
        type=Path,
        default=Path(r"C:\Program Files\Tencent\Weixin\4.1.11.54\Weixin.dll"),
    )
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    dll_path = args.dll.resolve()
    data = dll_path.read_bytes()
    actual_hash = hashlib.sha256(data).hexdigest()
    if actual_hash != EXPECTED_DLL_SHA256:
        raise SystemExit(
            f"refusing unpinned DLL: expected {EXPECTED_DLL_SHA256}, got {actual_hash}"
        )
    image_base, sections = parse_pe(data)
    if image_base != IMAGE_BASE:
        raise SystemExit(
            f"refusing unexpected image base: expected 0x{IMAGE_BASE:x}, got 0x{image_base:x}"
        )
    text_matches = [section for section in sections if section.name == ".text"]
    if len(text_matches) != 1:
        raise SystemExit(f"expected one .text section, got {len(text_matches)}")
    text = text_matches[0]
    functions = parse_pdata(data, sections, image_base)

    anchors: dict[str, dict[str, object]] = {}
    reference_vas: set[int] = set()
    for name, marker in TARGETS.items():
        marker_offsets = find_all(data, marker)
        if len(marker_offsets) != 1:
            raise SystemExit(f"expected one exact {name} marker, got {len(marker_offsets)}")
        marker_offset = marker_offsets[0]
        marker_va = file_offset_to_va(marker_offset, image_base, sections)
        pointer_slots = find_pointer_slots(data, marker_va, image_base, sections)
        reference_targets = {marker_va} | {
            int(slot["va"]) for slot in pointer_slots
        }
        reference_vas.update(reference_targets)
        anchors[name] = {
            "marker": marker,
            "marker_offset": marker_offset,
            "marker_va": marker_va,
            "pointer_slots": pointer_slots,
            "reference_targets": reference_targets,
        }

    refs_by_target = find_rip_relative_refs(
        data, text, reference_vas, image_base
    )
    targets: dict[str, object] = {}
    function_starts: set[int] = set()
    for name, anchor in anchors.items():
        refs = sorted(
            {
                ref
                for target in anchor["reference_targets"]
                for ref in refs_by_target[int(target)]
            }
        )
        xrefs = []
        for ref in refs:
            owner = function_for(ref, functions)
            if owner:
                function_starts.add(owner["start"])
            xrefs.append({"instruction_va": ref, "function": owner})
        targets[name] = {
            "ascii": bytes(anchor["marker"]).rstrip(b"\0").decode("ascii"),
            "file_offset": anchor["marker_offset"],
            "va": anchor["marker_va"],
            "pointer_slots": anchor["pointer_slots"],
            "candidate_rip_relative_xrefs": xrefs,
        }

    callers_by_target = find_direct_callers(
        data, text, function_starts, image_base, functions
    )
    callers = {
        f"0x{start:x}": callers_by_target[start]
        for start in sorted(function_starts)
    }
    report = {
        "schema_version": 1,
        "method": "bounded_pe_metadata_and_candidate_x64_byte_pattern_scan",
        "warning": (
            "Byte-pattern xrefs and callers are candidates until decoded from a "
            "known instruction boundary. They do not prove runtime reachability, "
            "key representation, or the current backup file format."
        ),
        "file": {
            "path": str(dll_path),
            "size_bytes": len(data),
            "sha256": actual_hash,
            "image_base": image_base,
        },
        "targets": targets,
        "candidate_direct_callers_of_referenced_functions": callers,
    }
    rendered = json.dumps(hexify(report), ensure_ascii=False, indent=2) + "\n"
    if args.output:
        output = args.output.resolve()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8", newline="\n")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
