"""Compiler-independent decoder data recognition, not patch or execution proof.

Tables and error strings derived from reviewed Google Brotli releases.
See references/BROTLI-LICENSE and references/binary-signatures.md.
"""

from __future__ import annotations

import re
import struct
from bisect import bisect_right
from heapq import merge
from typing import TYPE_CHECKING

from brotli_binary_data import normalize_ranges
from brotli_binary_layout import inspect_layout
from brotli_binary_match import elf_header, file_backed_ranges, program_headers

if TYPE_CHECKING:
    from brotli_binary_data import Buffer

CHUNK_BYTES = 1024 * 1024
ANCHOR_BYTES = 64
MAX_CANDIDATES = 4096
IMPLICIT_DISTANCE_COMMANDS = 128
CODE_LENGTH_TABLES = {
    "code_length_order": bytes((1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15)),
    "code_length_lengths": bytes((2, 2, 2, 3, 2, 2, 2, 4, 2, 2, 2, 3, 2, 2, 2, 4)),
    "code_length_values": bytes((0, 4, 3, 2, 0, 4, 3, 1, 0, 4, 3, 2, 0, 4, 3, 5)),
}
ERROR_STRING_SETS = {
    "prefixed": {
        "error_prefixed_block_switch": b"\0_ERROR_FORMAT_BLOCK_SWITCH\0",
        "error_prefixed_meta_nibble": b"\0_ERROR_FORMAT_EXUBERANT_META_NIBBLE\0",
        "error_prefixed_block_length_1": b"\0_ERROR_FORMAT_BLOCK_LENGTH_1\0",
        "error_prefixed_block_length_2": b"\0_ERROR_FORMAT_BLOCK_LENGTH_2\0",
    },
    "legacy": {
        "error_legacy_block_switch": b"\0BLOCK_SWITCH\0",
        "error_legacy_meta_nibble": b"\0EXUBERANT_META_NIBBLE\0",
        "error_legacy_block_length_1": b"\0BLOCK_LENGTH_1\0",
        "error_legacy_block_length_2": b"\0BLOCK_LENGTH_2\0",
    },
}
OTHER_BINARY_MAGICS = (
    b"MZ",
    b"\0asm",
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
)


def command_table(byteorder: str) -> bytes:
    insert_bits = (0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24)
    copy_bits = (0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24)
    cells = (0, 1, 0, 1, 8, 9, 2, 16, 10, 17, 18)
    insert_offsets, copy_offsets = [0], [2]
    for index in range(23):
        insert_offsets.append(insert_offsets[-1] + (1 << insert_bits[index]))
        copy_offsets.append(copy_offsets[-1] + (1 << copy_bits[index]))
    rows = []
    for symbol in range(704):
        cell = cells[symbol >> 6]
        copy = ((cell << 3) & 24) + (symbol & 7)
        insert = (cell & 24) + ((symbol >> 3) & 7)
        rows.append(
            struct.pack(
                byteorder + "BBbBHH",
                insert_bits[insert],
                copy_bits[copy],
                -1 if symbol >= IMPLICIT_DISTANCE_COMMANDS else 0,
                min(copy_offsets[copy] - 2, 3),
                insert_offsets[insert],
                copy_offsets[copy],
            )
        )
    return b"".join(rows)


ERROR_SIGNATURES = {
    name: value for strings in ERROR_STRING_SETS.values() for name, value in strings.items()
}
SIGNATURES = {
    **CODE_LENGTH_TABLES,
    "command_lut_le": command_table("<"),
    "command_lut_be": command_table(">"),
    **ERROR_SIGNATURES,
}
ANCHORS = re.compile(
    b"|".join(
        b"(?P<" + name.encode() + b">" + re.escape(value[:ANCHOR_BYTES]) + b")"
        for name, value in SIGNATURES.items()
        if name not in ERROR_SIGNATURES
    )
)
# Text anchors skip zero padding efficiently and leave shared NULs unconsumed.
# Full signature verification below still requires both NUL boundaries.
ERROR_ANCHORS = re.compile(
    b"|".join(
        # A literal before the group enables the regex's first-byte search filter.
        re.escape(value[1:2]) + b"(?P<" + name.encode() + b">" + re.escape(value[2:-1]) + b")"
        for name, value in ERROR_SIGNATURES.items()
    )
)


def _scan_tables(
    data: Buffer, ranges: list[tuple[int, int]], max_candidates: int
) -> tuple[dict, bool, int]:
    found = {}
    candidates = 0
    union, starts, coverage_ends = normalize_ranges(ranges)
    for start, end in union:
        for position in range(start, end, CHUNK_BYTES):
            chunk = data[position : min(end, position + CHUNK_BYTES + ANCHOR_BYTES - 1)]
            for match in merge(
                ANCHORS.finditer(chunk), ERROR_ANCHORS.finditer(chunk), key=lambda row: row.start()
            ):
                if match.start() >= CHUNK_BYTES:
                    continue
                name = match.lastgroup or ""
                if name in found:
                    continue
                candidates += 1
                if candidates > max_candidates:
                    return found, True, candidates
                signature = SIGNATURES[name]
                offset = position + match.start() - int(name in ERROR_SIGNATURES)
                owner = bisect_right(starts, offset) - 1
                if (
                    owner >= 0
                    and offset + len(signature) <= coverage_ends[owner]
                    and data[offset : offset + len(signature)] == signature
                ):
                    found[name] = {"id": name, "file_offset": offset, "size_bytes": len(signature)}
    return found, False, candidates


def scan_tables(data: Buffer, ranges: list[tuple[int, int]]) -> tuple[dict, bool]:
    found, limited, _ = _scan_tables(data, ranges, MAX_CANDIDATES)
    return found, limited


def _accepted_tables(found: dict[str, dict]) -> list[dict]:
    accepted = [value for name, value in found.items() if name.startswith("command_lut_")]
    if CODE_LENGTH_TABLES.keys() <= found.keys():
        accepted.extend(found[name] for name in CODE_LENGTH_TABLES)
    return accepted


def _backport_markers(found: dict, tables: list[dict]) -> list[dict]:
    return [
        found[name]
        for strings in ERROR_STRING_SETS.values()
        if tables and strings.keys() <= found.keys()
        for name in strings
    ]


def _layout_scoped_tables(data: Buffer) -> tuple[list[dict], list[dict], bool, dict]:
    layout = inspect_layout(data)
    layouts = layout["slices"] or [layout]
    matches = []
    markers = []
    candidates = 0
    limited = False
    layout_gaps = list(layout["gaps"])
    for slice_index, child in enumerate(layouts):
        if layout["slices"]:
            layout_gaps.extend(child["gaps"])
        range_rows = child["ranges"]["data"]
        ranges = [(row["file_offset"], row["size"]) for row in range_rows]
        found, slice_limited, used = _scan_tables(data, ranges, max(0, MAX_CANDIDATES - candidates))
        candidates += used
        limited |= slice_limited
        accepted = _accepted_tables(found)
        slice_markers = _backport_markers(found, accepted)
        for match in [*accepted, *slice_markers]:
            match.update(
                format=child["kind"],
                machine=child["machine"],
                bits=child["bits"],
                byteorder=child["byteorder"],
            )
            if layout["slices"]:
                match["slice_index"] = slice_index
                match["slice_offset"] = child["slice_offset"]
            virtual_addresses = {
                row[address] + match["file_offset"] - row["file_offset"]
                for row in range_rows
                for address in ("rva", "vmaddr")
                if address in row
                and row["file_offset"] <= match["file_offset"]
                and match["file_offset"] + match["size_bytes"] <= row["file_offset"] + row["size"]
            }
            if virtual_addresses:
                match["virtual_addresses"] = sorted(virtual_addresses)
        matches.extend(accepted)
        markers.extend(slice_markers)
        if slice_limited:
            break
    return matches, markers, limited, {**layout, "gaps": layout_gaps}


def _recognized_layout_result(data: Buffer, result: dict) -> dict:
    matches, markers, candidate_limited, layout = _layout_scoped_tables(data)
    layout_limited = bool(layout["gaps"])
    reasons = []
    if candidate_limited:
        reasons.append("Decoder signature candidate limit reached; recognition is incomplete.")
    if layout_limited:
        reasons.append("Binary layout is incomplete: " + "; ".join(layout["gaps"]))
    if not reasons:
        reasons.append("Decoder table signatures identify data, not patch state or executable use.")
    return {
        **result,
        "status": "decoder_tables_detected" if matches else "not_detected",
        "scope": "loader_data_ranges",
        "format": layout["kind"],
        "matches": matches,
        "backport_markers": markers,
        "limited": candidate_limited or layout_limited,
        "layout_gaps": layout["gaps"],
        "reason": " ".join(reasons),
    }


def recognize_decoder_data(data: Buffer) -> dict:
    result = {
        "status": "not_detected",
        "scope": "none",
        "matches": [],
        "backport_markers": [],
        "limited": False,
    }
    if data.startswith(b"\x7fELF"):
        try:
            _, ranges = file_backed_ranges(data)
        except (ValueError, struct.error):
            return {
                **result,
                "limited": True,
                "reason": "Cannot scope decoder signatures to ELF load segments.",
            }
        result["scope"] = "elf_load_segments"
    elif data.startswith(OTHER_BINARY_MAGICS):
        return _recognized_layout_result(data, result)
    else:
        return result
    found, limited = scan_tables(data, ranges)
    accepted = _accepted_tables(found)
    markers = _backport_markers(found, accepted)
    if result["scope"] == "elf_load_segments" and accepted:
        segments = list(program_headers(data, elf_header(data)))
        for row in [*accepted, *markers]:
            row["virtual_addresses"] = sorted(
                {
                    virtual + row["file_offset"] - start
                    for kind, _, start, virtual, _, size, _, _ in segments
                    if kind == 1
                    and start <= row["file_offset"]
                    and row["file_offset"] + row["size_bytes"] <= start + size
                }
            )
    return {
        **result,
        "status": "decoder_tables_detected" if accepted else "not_detected",
        "matches": accepted,
        "backport_markers": markers,
        "limited": limited,
        "reason": "Decoder table signatures identify data, not patch state or executable use."
        if not limited
        else "Decoder signature candidate limit reached; recognition is incomplete.",
    }
