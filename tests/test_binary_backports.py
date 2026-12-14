"""Error-code metadata can identify a possible backport, never prove its code fix."""

import contextlib
import io
import json
import os
import shutil
import subprocess
from pathlib import Path

import brotli_binary_signatures as signatures
import brotli_inventory as scanner
import pytest
from brotli_binary_match import CodeReference
from test_binary_inventory import run_scan
from test_binary_match import elf, reference, write_catalog
from test_binary_metadata import elf_with_symbols, encoded_version, x86_return
from test_binary_signatures import wasm_data

# Independently transcribed from the reviewed decode.h error-code list. These
# strings are contiguous here to exercise shared NUL terminators and overlap.
ERROR_NAMES = (
    b"BLOCK_SWITCH",
    b"EXUBERANT_META_NIBBLE",
    b"BLOCK_LENGTH_1",
    b"BLOCK_LENGTH_2",
)
TABLE = signatures.SIGNATURES["command_lut_le"]


def error_strings(*, prefixed=True, names=ERROR_NAMES):
    prefix = b"_ERROR_FORMAT_" if prefixed else b""
    return b"\0" + b"\0".join(prefix + name for name in names) + b"\0"


@pytest.mark.parametrize("prefixed", [True, False])
def test_error_string_metadata_has_exact_offsets_and_loader_scope(prefixed):
    payload = error_strings(prefixed=prefixed)
    data = elf(TABLE + payload)
    result = scanner.assess_binary(data, [])
    recognition = result["recognition"]
    markers = recognition["backport_markers"]
    assert len(markers) == 4
    assert recognition["scope"] == "elf_load_segments"
    for row, name in zip(markers, ERROR_NAMES, strict=True):
        text = (b"_ERROR_FORMAT_" if prefixed else b"") + name
        offset = data.index(b"\0" + text + b"\0")
        assert row["file_offset"] == offset
        assert row["size_bytes"] == len(text) + 2
        assert row["virtual_addresses"] == [0x401000 + offset - (len(data) - len(TABLE + payload))]
    assert result["patch_status"] == "unknown"
    assert "possible backport" in result["reason"]
    assert not result["code_matches"]


@pytest.mark.parametrize("prefixed", [True, False])
def test_markers_require_decoder_tables_and_every_companion_string(prefixed):
    strings = error_strings(prefixed=prefixed)
    assert not signatures.recognize_decoder_data(elf(strings))["backport_markers"]
    for missing in ERROR_NAMES:
        partial = error_strings(prefixed=prefixed, names=[n for n in ERROR_NAMES if n != missing])
        result = signatures.recognize_decoder_data(elf(TABLE + partial))
        assert result["matches"]
        assert not result["backport_markers"]


@pytest.mark.parametrize("prefixed", [True, False])
def test_marker_names_require_nul_boundaries_and_loaded_bytes(prefixed):
    strings = error_strings(prefixed=prefixed)
    for contents in (strings[1:], strings[:-1], b"X" + strings[1:], strings[:-1] + b"X"):
        assert not signatures.recognize_decoder_data(elf(TABLE + contents))["backport_markers"]
    assert not signatures.recognize_decoder_data(elf(TABLE) + strings)["backport_markers"]
    first = b"\0" + (b"_ERROR_FORMAT_" if prefixed else b"") + b"BLOCK_SWITCH\0"
    # Adjacent mappings may be read together, but cannot jointly own a string.
    found, limited = signatures.scan_tables(first, [(0, 4), (4, len(first) - 4)])
    assert not found
    assert not limited


def test_marker_overlap_chunk_boundaries_and_wasm_data_scope(tmp_path, monkeypatch):
    monkeypatch.setattr(signatures, "CHUNK_BYTES", 128)
    path = tmp_path / "decoder.wasm"
    payload = TABLE + bytes(126 - len(TABLE) % 128) + error_strings()
    data = wasm_data(payload)
    path.write_bytes(data)
    catalog = write_catalog(tmp_path, [reference(machine=62)])
    result = run_scan(path, "--code-references", catalog)
    binary = json.loads(result.stdout)["findings"][0]
    recognition = binary["recognition"]
    assert recognition["scope"] == "loader_data_ranges"
    assert len(recognition["backport_markers"]) == 4
    assert all("virtual_addresses" not in row for row in recognition["backport_markers"])
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        assert (
            scanner.main(
                [str(path), "--code-references", str(catalog), "--no-flirt", "--no-xrefs", "--json"]
            )
            == 3
        )
    report = json.loads(output.getvalue())
    assert report["findings"][0]["evidence"]["recognition"] == recognition
    assert "possible backport" in scanner.render_text(report)
    assert "do not prove fixed code" in scanner.render_text(report)


def test_marker_work_limit_keeps_completed_evidence_without_clearing_gaps(monkeypatch):
    monkeypatch.setattr(signatures, "MAX_CANDIDATES", 5)
    partial = signatures.SIGNATURES["command_lut_be"][:64] + b"x"
    result = scanner.assess_binary(elf(TABLE + error_strings() + partial), [])
    assert result["recognition"]["limited"]
    assert len(result["recognition"]["backport_markers"]) == 4
    assert any("signature candidate limit" in gap for gap in result["gaps"])
    assert result["patch_status"] == "unknown"


def test_old_version_with_markers_gets_backport_guidance_and_keeps_warning(tmp_path):
    target = tmp_path / "libbrotlidec.so"
    code = x86_return(encoded_version(1, 2, 0))
    target.write_bytes(
        elf_with_symbols(
            code + TABLE + error_strings(),
            62,
            [{"name": "BrotliDecoderVersion", "size": len(code)}],
        )
    )
    catalog = write_catalog(tmp_path, [reference(machine=62)])
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        assert scanner.main([str(target), "--code-references", str(catalog), "--json"]) == 1
    report = json.loads(output.getvalue())
    finding = report["findings"][0]
    assert report["user_summary"]["title"] == "Possible Brotli backport needs verification"
    assert finding["patch_status"] == "potentially_vulnerable"
    assert len(finding["evidence"]["recognition"]["backport_markers"]) == 4
    assert "reports Brotli 1.2.0; possible backport found" in scanner.render_text(report)
    assert "partial backport" in scanner.render_text(report)
    binary = json.loads(run_scan(target, "--code-references", catalog).stdout)["findings"][0]
    assert binary["patch_status"] == "potentially_vulnerable"
    assert binary["recognition"] == finding["evidence"]["recognition"]


@pytest.mark.parametrize("status", ["potentially_vulnerable", "vulnerable_source", "unknown"])
def test_backport_summary_preserves_separate_copy_warnings(status):
    backport = scanner.finding(
        "backport.so",
        "binary_version_candidate",
        "potentially_vulnerable",
        "fixture",
        recognition={"backport_markers": [{"id": "fixture"}]},
    )
    other = scanner.finding("other-copy", "binary_version_candidate", status, "fixture")
    report = {"findings": [backport, other], "coverage": {"gap_count": 0}}
    summary = scanner.summarize(report)
    assert ("backport" in summary["title"]) == (status == "unknown")
    assert summary["status"] == "needs_attention"


@pytest.mark.parametrize("state", ["vulnerable", "fixed"])
def test_marker_injection_never_overrides_code_or_clears_other_copies(state):
    entry = reference(state=state)
    ref = CodeReference.from_json(entry)
    payload = ref.code + TABLE + error_strings() + error_strings(prefixed=False)
    result = scanner.assess_binary(elf(payload), [ref])
    assert result["patch_status"] == state + "_code_match"
    assert len(result["recognition"]["backport_markers"]) == 8
    item = scanner.finding(
        "decoder",
        result["kind"],
        result["patch_status"],
        result["reason"],
        recognition=result["recognition"],
    )
    assert "decoder code matched" in scanner.explain_finding(item)["result"]


@pytest.mark.skipif(not os.environ.get("BROTLI_TEST_SOURCES"), reason="Optional trusted C builds")
@pytest.mark.parametrize("release", ["1.0.9", "1.0.10", "1.1.0", "1.1.1", "1.2.0", "1.2.1"])
def test_real_hardened_release_pairs_have_markers_only_after_fix(tmp_path, release):
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("Requires trusted C compiler")
    tree = Path(os.environ["BROTLI_TEST_SOURCES"]).resolve() / f"brotli-{release}"
    target = tmp_path / "libbrotlidec.so"
    sources = sorted((tree / "c/common").glob("*.c")) + sorted((tree / "c/dec").glob("*.c"))
    subprocess.run(  # noqa: S603 -- Explicit opt-in compilation of trusted fixture sources.
        [
            compiler,
            "-O2",
            "-fPIC",
            "-shared",
            "-fstack-protector-strong",
            "-I",
            str(tree / "c/include"),
            *map(str, sources),
            "-o",
            str(target),
            "-lm",
        ],
        check=True,
        capture_output=True,
    )
    result = scanner.assess_binary(target.read_bytes(), [])
    assert result["recognition"]["matches"]
    assert bool(result["recognition"]["backport_markers"]) == (
        release in {"1.0.10", "1.1.1", "1.2.1"}
    )
    assert result["patch_status"] not in {"fixed_code_match", "vulnerable_code_match"}
