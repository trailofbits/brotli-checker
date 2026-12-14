import contextlib
import io
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills/brotli-checker/scripts"))
import brotli_binary_metadata as metadata
import brotli_inventory as scanner
import brotli_wasm_profiles as wasm_profiles
from test_binary_inventory import run_scan
from test_binary_match import reference, write_catalog
from test_binary_metadata import elf_with_symbols, encoded_version, x86_return
from test_flirt_integration import run_main
from test_wasm_profiles import catalog, module, state_only_module


@pytest.fixture
def code_catalog(tmp_path):
    # These cases test metadata and reporting; packaged-profile checks are separate.
    return write_catalog(tmp_path, [reference(machine=62)])


@pytest.mark.parametrize(
    ("version", "status", "exit_code"),
    [
        ((1, 0, 9), "potentially_vulnerable", 1),
        ((1, 1, 0), "potentially_vulnerable", 1),
        ((1, 2, 0), "potentially_vulnerable", 1),
        ((1, 0, 10), "unknown", 3),
        ((1, 1, 1), "unknown", 3),
        ((1, 2, 1), "unknown", 3),
        ((2, 0, 0), "unknown", 3),
    ],
)
def test_reported_versions_warn_but_never_clear_binaries(
    tmp_path, code_catalog, version, status, exit_code
):
    target = tmp_path / "libbrotli.so"
    target.write_bytes(
        elf_with_symbols(
            x86_return(encoded_version(*version)), 62, [{"name": "BrotliDecoderVersion"}]
        )
    )
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        assert (
            scanner.main(
                [
                    str(target),
                    "--code-references",
                    str(code_catalog),
                    "--no-flirt",
                    "--no-xrefs",
                    "--json",
                ]
            )
            == exit_code
        )
    report = json.loads(output.getvalue())
    assert len(report["findings"]) == 1
    finding = report["findings"][0]
    assert finding["patch_status"] == status
    assert finding["evidence"]["decoder_metadata"]["versions"][0]["version"] == ".".join(
        map(str, version)
    )
    assert not finding["evidence"]["code_matches"]
    assert report["result"] != "reported_items_meet_fix_rules"
    text = scanner.render_text(report)
    if status == "potentially_vulnerable":
        assert "reports Brotli" in text
        assert "backport" in text
        assert "Possible vulnerable Brotli source" not in text
    result = run_scan(target, "--code-references", code_catalog)
    binary = json.loads(result.stdout)["findings"][0]
    assert binary["patch_status"] == ("not_assessed" if status == "unknown" else status)
    assert binary["decoder_metadata"] == finding["evidence"]["decoder_metadata"]


def test_imported_version_does_not_warn_as_embedded(tmp_path, code_catalog):
    target = tmp_path / "consumer.so"
    target.write_bytes(
        elf_with_symbols(
            x86_return(encoded_version(1, 2, 0)),
            62,
            [{"name": "BrotliDecoderVersion", "index": 0}],
        )
    )
    result = run_scan(target, "--code-references", code_catalog)
    finding = json.loads(result.stdout)["findings"][0]
    assert finding["patch_status"] == "not_assessed"
    assert finding["linkage"] == "decoder_import"
    assert not finding["decoder_metadata"]["versions"]


@pytest.mark.parametrize(("patch", "exit_code"), [(0, 1), (1, 3)])
def test_metadata_work_limit_records_gap_and_preserves_partial_evidence(
    tmp_path, code_catalog, monkeypatch, patch, exit_code
):
    code = x86_return(encoded_version(1, 2, patch))
    target = tmp_path / "libbrotli.so"
    target.write_bytes(
        elf_with_symbols(
            code * 2,
            62,
            [
                {"name": "BrotliDecoderVersion", "size": len(code)},
                {
                    "name": "BrotliDecoderVersion",
                    "address": 0x400100 + len(code),
                    "size": len(code),
                },
            ],
        )
    )
    monkeypatch.setattr(metadata, "MAX_MAPPING_WORK", 1)
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        assert (
            scanner.main(
                [
                    str(target),
                    "--code-references",
                    str(code_catalog),
                    "--no-flirt",
                    "--no-xrefs",
                    "--json",
                ]
            )
            == exit_code
        )
    report = json.loads(output.getvalue())
    assert report["coverage"]["gap_count"] == 1
    assert "mapping work limit" in report["coverage"]["gaps"][0]["reason"]
    evidence = report["findings"][0]["evidence"]["decoder_metadata"]
    assert evidence["limited"]
    assert [version["version"] for version in evidence["versions"]] == [f"1.2.{patch}"]


def test_old_version_cannot_hide_affected_code_and_fixed_code_cannot_clear_old_version(monkeypatch):
    from brotli_binary_match import CodeAssessment  # noqa: PLC0415

    data = elf_with_symbols(
        x86_return(encoded_version(1, 2, 0)), 62, [{"name": "BrotliDecoderVersion"}]
    )
    for states, expected in [
        (["vulnerable"], "vulnerable_code_match"),
        (["vulnerable", "fixed"], "mixed_code_matches"),
        (["fixed"], "potentially_vulnerable"),
    ]:
        assessment = CodeAssessment([{"state": state} for state in states], "test matches")
        monkeypatch.setattr(scanner, "match_code", lambda *_, result=assessment: result)
        actual = scanner.assess_binary(data, [])
        assert actual["patch_status"] == expected
        assert actual["code_matches"] == assessment.matches


def test_partial_wasm_profiles_remain_visible_without_claiming_decoder_or_fix(
    tmp_path, monkeypatch
):
    references = catalog(module(0), module(1))
    monkeypatch.setattr(wasm_profiles, "load_wasm_profile_catalog", lambda: references)
    target = tmp_path / "renamed.wasm"
    target.write_bytes(state_only_module(0))
    assessment = scanner.assess_binary(target.read_bytes(), [])
    assert assessment["patch_status"] == "unknown"
    assert assessment["detection_status"] == "function_profile_candidate"
    assert assessment["kind"] == "binary_candidate"
    code_references = write_catalog(tmp_path, [reference(salt=b"unused")])
    status, output, error = run_main(
        target, "--no-flirt", "--code-references", code_references, "--json"
    )
    assert not error
    assert status == 3
    report = json.loads(output)
    finding = report["findings"][0]
    assert finding["patch_status"] == "unknown"
    assert finding["evidence"]["wasm_profiles"]["candidates"]
    assert finding["evidence"]["detection_status"] == "function_profile_candidate"
