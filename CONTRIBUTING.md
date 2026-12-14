# Contributing

Use Python 3.12–3.15 and [uv](https://docs.astral.sh/uv/) 0.13.15 or later. The
default scanner uses only the standard library; source discovery uses pinned
Trailmark. Optional FLIRT uses the pinned `flirt` extra on Python 3.12-3.14.
Development, security, and mutation tools are separate locked groups.

## Checks

```sh
make dev
make lint
make test
make security
make mutations
```

`make lint` checks Ruff formatting, lint rules, and ty types; `make format`
applies formatting and lint fixes. The offline test suite runs on Python
3.12–3.15 in Linux CI and Python 3.12 on macOS, with an 80% combined line and
branch coverage floor.

Each pytest process creates and removes its own default temporary root. Pass
`--basetemp` explicitly to retain a chosen root for debugging.

`make security` runs zizmor's offline pedantic workflow checks and pip-audit
against the complete hashed lockfile export, including optional extras. Advisory
queries require network access.

`make mutations` uses pytest-gremlins with isolated subprocesses, fresh results,
and all default mutation operators. It first runs `make known-answers`, which
requires CMake 3.24+ and network access to download six checksum-pinned upstream
releases. Only `tests/known_answers/{CMakeLists.txt,answers.json}` is committed;
downloaded dependencies and build metadata stay in the ignored `.deps/` folder.
Their known scan answers cover pristine and modified vulnerable/fixed sources.
The ordinary offline suite skips these cases until dependencies are populated.

To check error-string backport indicators against hardened shared libraries
built from all six releases, run
`BROTLI_TEST_SOURCES=tests/known_answers/.deps uv run --locked pytest tests/test_binary_backports.py --no-cov`.
This compiles trusted sources with the local `cc` and never executes the output.

CI runs one mutation shard per scanner module; the largest modules use three
interaction-safe operator groups. FLIRT uses these groups to keep its complete
mutation run within each job's 15-minute limit. The shard wrapper proves that the
combined semantic population exactly equals pytest-gremlins' default five-operator
population, then binds the source and report hashes in an adjacent manifest.
The aggregate gate requires the complete maintained shard plan. Branch pushes are
checked through pull requests; main pushes are checked directly, avoiding
duplicate PR/push mutation runs. The gate requires at least an 80% score,
results from every scanner module, and no errors or skipped files. Only the
four standalone CLI bootstrap guards have pardons: inverting them launches
argparse during test collection. The gate checks their exact locations and
rejects other pardons. Standalone help tests cover the entry points. JSON and
HTML reports go to `coverage/gremlins/`. Confirmed mutation-induced timeouts
count as detections under pytest-gremlins' scoring.
The 60-second mutant timeout leaves headroom for module-level mutations that
select the full suite; timeout detections must pass the harness's solo rerun
and unmutated control confirmation.

Keep tests on the normal Python import path so mutation instrumentation runs.
Give binary and archive parameter sets short, explicit pytest IDs: gremlins
reselects collected node IDs, and byte-derived IDs can be too large or invalid
when passed back to pytest.
Load large compiled-reference catalogs lazily in optional build tests. Source/reporting
CLI tests should use a small explicit catalog; dedicated packaged-catalog and linked
binary tests retain full corpus checks. Eager import-time loads inflate every mutant
subprocess and misattribute coverage to test collection.
Do not replace scanner imports with direct `exec_module` or `runpy.run_path`.
Keep the ordinary suite offline. Document optional downloads and trusted
compiler inputs separately.

CI retains only each mutation shard's `gremlins.json` and source/population-bound
`shard.json`. Those are the aggregate gate's complete inputs; generated HTML stays
local rather than multiplying artifact transfer volume. Artifact downloads retry
three times into distinct directories and remain failures if no complete download
succeeds. The aggregate score threshold and complete-population validation do not
change. Static typing installs all analysis/assurance extras so developer-only
oracle imports are checked in an explicitly complete environment.

Each pytest invocation owns a fresh temporary root through `conftest.py` and
releases it with the configuration's cleanup stack. Mutation subprocesses do not
share pytest's numbered-directory retention allocator. No harness CLI flags or
environment settings are forwarded to application subprocesses. Explicit
`--basetemp` and `PYTEST_DEBUG_TEMPROOT` requests are honored; the former remains
caller-owned for retention. Warnings and mutation errors remain failures.

### Parser fuzzing

The development fuzz entry points import parser functions directly; they never
execute inspected artifacts, invoke target loaders, or contact a network:

```sh
uv run python scripts/fuzz_binary_analysis.py --write-seeds /tmp/fuzz-seeds
uv run python scripts/fuzz_binary_analysis.py /tmp/fuzz-seeds/layout-* \
  /tmp/fuzz-seeds/payload-* /tmp/fuzz-seeds/oci-* \
  /tmp/fuzz-seeds/graph-* /tmp/fuzz-seeds/debug-*
uv run python scripts/fuzz_package_provenance.py corpus/*
```

Coverage-guided runners may import either module's `fuzz_one` function. Start
from the generated structured binary seeds and retained package/provenance
inputs; random magic prefixes alone do not exercise deep parser invariants.
Unexpected exceptions are findings. Expected malformed-input `ValueError` and
Unicode decoding failures are rejected inputs, not crashes.

The resource-bounded corpus and campaign launchers currently support Linux only;
other platforms fail closed before execution. This is a development-runner limit,
not a restriction on the portable offline scanner. Do not bypass the memory guard
to run a campaign on an unqualified platform.

The maintained Atheris adapter pins the reviewed backend and instruments the
selected harness and its imports. Atheris currently supports Python 3.11-3.14;
use Python 3.14 and bound the campaign by both run count and total time:

```sh
uv run --python 3.14 --group fuzz python scripts/run_atheris_campaign.py \
  binary /tmp/fuzz-seeds artifacts/fuzz-binary \
  --runs 10000 --seconds 60 --memory-bytes 2147483648 \
  --max-input-bytes 16777216
```

Run package/provenance coverage with `package` in place of `binary`. Atheris is
development-only and is not imported by production scans. Treat a native crash,
uncaught exception, or resource termination as a finding/incomplete campaign;
do not convert it into an expected malformed-input result.

For retained-corpus replay, serialize and isolate inputs with the checked-in
runner. It hashes stable regular input files, uses one worker, keeps per-input
logs and an atomic manifest, applies a per-process address-space limit, and
uses a process-group deadline:

```sh
uv run python scripts/run_fuzz_corpus.py binary artifacts/fuzz-run \
  /tmp/fuzz-seeds/* --memory-bytes 1073741824 --timeout-seconds 30
```

The bounded runner currently requires Linux address-space enforcement and GNU
`timeout`; it also recognizes Homebrew's `gtimeout` name but fails closed on
platforms where the maintained per-process memory cap is unavailable. It
refuses symlink inputs, concurrent runs, existing output directories, and
nonpositive limits. Its RSS field is an upper bound for child processes, not
aggregate host memory. A timeout, signal, or resource failure remains a
failed/incomplete run; it is never counted as a successful fuzz result. Keep
sustained campaigns and large corpora out of the repository unless their
retained cases protect a specific parser invariant.

## Reference and dependency updates

Preserve conservative results: fixed evidence for one copy must not clear an
unknown or affected copy. Source rules and compiled references need provenance
and positive/negative controls. Keep third-party notices with derived data.
Record validation commands, results, and limits in the pull request; keep local
run reports out of the repository.

Dependency-field collection belongs to `brotli_dependencies.py`; source import,
API, and FFI leads belong to `brotli_source_leads.py`. These produce review leads,
not deployment or version verdicts. Keep source samples bounded and do not retain
a full token index merely to return a small sample. Use normal module imports in
tests so mutation instrumentation includes these modules.

Independent-port source fingerprints share the source registry but require an
explicit implementation, analogous-issue relation, immutable source URL, verified
SHA-256/Git blob, and reviewed upstream fix. Preserve legacy Google C entries.
`make verify-fingerprints` downloads and checks both families' exact/modified
classification boundaries. Port-specific status checks are provenance controls,
not proof of reachability or a replacement for reviewing the complete fix.

To review dependency updates, run `uv lock --upgrade` and the checks above.
Resolution permits the latest stable releases; Dependabot proposals retain their
seven-day cooldown. Keep GitHub Actions pinned to full commit SHAs with exact
release comments.

### Compiled references

The optional function-level FLIRT catalog is generated separately by
`scripts/build_flirt_references.py`; see the
[FLIRT reference guide](skills/brotli-checker/references/flirt.md). Use its
build/merge commands, never hand-edit generated PAT or manifest files. The builder
and runtime share one strict format validator. Retain source/header/object hashes,
compiler flags, and portability notes; reject name collisions after merging too.
Use `uv run --extra flirt pytest tests/test_flirt.py tests/test_flirt_reference_builder.py
tests/test_flirt_integration.py --no-cov` for focused real-backend checks.
CI validates the complete packaged bundle once with
`BROTLI_FLIRT_REFERENCE_TESTS=1`; it is not loaded in every mutant subprocess.
CI installs the extra where supported, including mutation shards; Python 3.15
exercises the core and explicit unavailable-backend path instead.

Generate catalogs from complete, trusted local upstream trees with an ELF
GCC-like compiler:

```sh
python3 scripts/build_binary_references.py /sources/brotli-1.2.0 /sources/brotli-1.2.1 \
  --cc cc --output compiled-references.json.gz
```

Defaults compile `-O2` and `-O3`, each with PIC and non-PIC flags. Repeat
`--cflags='...'` for other profiles. The tool verifies `decode.c` against the
reviewed source registry, compiles without executing target code, and rejects
unsupported relocations/layouts. Headers, compiler, and flags remain trusted
inputs; header paths and contents receive a separate aggregate hash. The tool
handles ELF32/64, REL/RELA, either supported byte order, and split executable
sections. Its automatic scope preserves complete decoder-text references when
the patch-bearing functions co-locate in one section and the complete section
population fits the limit. For function-section objects, it selects all emitted
sections for the literal/command/distance block-switch functions, their safe
variants, and normal/safe command processing, plus separately emitted related
role clones/cold functions and `DecodeBlockTypeAndLength` helpers. Missing,
malformed, or over-budget roles fail closed; unrelated public API sections are
not made mandatory.

Scoped entries use `code_scope=patch_bearing_sections_v1`, declare the exact
`patch_functions`, bind them positionally to `section_functions`, and qualify
their IDs with the scope. Do not edit these fields by hand. Relocation masks in
`elf-relocations.json` preserve instruction bits; unknown relocation types fail
closed. Linker instruction rewrites need explicit handling and controls against
real linked output. The tool validates the finished catalog before atomically
replacing output. `.gz` output is deterministic gzip; plain JSON remains
accepted. Merge independently built target catalogs with repeated
`--merge target.json.gz` arguments, with no source-tree argument required.
Generate the packaged catalog with this tool rather than editing it by hand.

To generate a linker-GC profile, compile the reference object with function and
data sections, then validate linked applications with garbage collection:

```sh
python3 scripts/build_binary_references.py /sources/brotli-1.0.9 \
  /sources/brotli-1.0.10 --cc cc \
  --cflags='-O2 -fPIC -ffunction-sections -fdata-sections' \
  --output gc-reference.json.gz
```

Repeat the affected/fixed release pairs for all intended optimization and
PIC/non-PIC profiles. `--gc-sections` is a linker option used by the real linked
controls, not a compiler option stored in the reference flags. A reference match
still does not prove that separately matched sections belong to one decoder copy.

The [build matrix](docs/usage.md#compiled-decoder-evidence) records packaged
coverage and toolchain limits. For GCC cross-compilers, repeat the four default
profiles with `-marm`/`-mthumb` for ARM, `-mno-relax` for RISC-V, or `-EB` for
big-endian MIPS. Packaged LoongArch profiles use GCC 14 with the Debian LoongArch
sysroot and Clang 19 with `--target=loongarch64-linux-gnu -mno-relax`; see the
matrix for declaration headers and the upstream portability change.
For Brotli 1.2.0/1.2.1, append `&& !defined(__loongarch__)` to the
`BROTLI_GNUC_HAS_ATTRIBUTE(model, 3, 0, 3)` guard in `c/common/platform.h`.
Keep `decode.c` unchanged and use `--build-note` to record this change and the
declaration sysroot, as in the packaged LoongArch entries. Recompute headers'
aggregate hash through the builder. No downloaded source trees belong in git.

## Optional validation

The ordinary suite tests source discovery with Trailmark graph models without
downloading grammars. To exercise real C, JavaScript, and TypeScript parsing:

```sh
BROTLI_TRAILMARK_TESTS=1 uv run --locked pytest tests/test_source_discovery.py --no-cov
```

The first run can download parser grammars. A separate CI job runs these tests;
they inspect synthetic source and never execute it.

`make verify-fingerprints` downloads registered decoder sources, checks their
hashes and classifications, and checks modified variants. Downloaded source is
never executed.

Real ELF integration tests require `cc`, `ar`, `strip`, and six local upstream
trees named `brotli-1.0.9`, `brotli-1.0.10`, `brotli-1.1.0`, `brotli-1.1.1`,
`brotli-1.2.0`, and `brotli-1.2.1`:

```sh
BROTLI_TEST_SOURCES=/sources uv run --locked pytest tests/test_binary_builds.py --no-cov
```

Run on a Linux ELF build host. These tests exercise optimization/PIC profiles,
PIE/non-PIE links, stripped binaries, removed section headers, and archive
members. By default they never execute the resulting applications. Set
`BROTLI_TEST_CC`, `BROTLI_TEST_AR`, and `BROTLI_TEST_STRIP` for cross tools;
`BROTLI_TEST_CFLAGS` and `BROTLI_TEST_LDFLAGS` add target flags. Set
`BROTLI_TEST_GC_SECTIONS=1` to add `-ffunction-sections -fdata-sections` and
`-Wl,--gc-sections`. GC mode verifies that all required patch roles survive,
unrelated APIs are discarded, and a version-only link with every required role
discarded receives no code-state match. Each real artifact is checked against
the paired affected/fixed release references, so opposite-state matches fail.
Set `BROTLI_LARGE_FILE_TESTS=1` when running the full suite to include the optional
multi-GiB hashing and CLI regressions.

For an explicit benign runtime check, set `BROTLI_TEST_RUNNER` to a trusted QEMU
user-mode command and the target libc sysroot. No host-wide binfmt registration
is required. The fixture decodes one fixed valid payload using both one-shot and
streaming APIs, compares every output byte, and checks the decoder version.
It runs normal, stripped, and section-header-free variants with a timeout and
strict exit/stdout/stderr checks. This is a runtime/ABI smoke test, not a CVE
trigger or a patch-state oracle; affected and fixed releases should both pass it.
The production scanner never invokes this runner.

For example, with trusted RISC-V64 cross tools and QEMU installed:

```sh
make known-answers
BROTLI_TEST_SOURCES=tests/known_answers/.deps \
BROTLI_TEST_CC=riscv64-linux-gnu-gcc \
BROTLI_TEST_AR=riscv64-linux-gnu-ar \
BROTLI_TEST_STRIP=riscv64-linux-gnu-strip \
BROTLI_TEST_CFLAGS=-mno-relax \
BROTLI_TEST_LDFLAGS=-Wl,--no-relax \
BROTLI_TEST_RUNNER='qemu-riscv64 -L /usr/riscv64-linux-gnu' \
uv run --locked pytest tests/test_binary_builds.py --no-cov \
  --junitxml=artifacts/qemu-riscv64.xml -o junit_family=xunit1
```

JUnit properties record compiler/flags, target identity, runner, artifact/runtime
check counts, GC/missing-role checks, the paired release, selected reference
catalog, and packaged-corpus compatibility for each variant. Set
`BROTLI_TEST_REFERENCE_CATALOG=/path/to/candidate.json.gz` to validate a candidate
catalog without replacing the packaged file. Set
`BROTLI_TEST_REQUIRE_PACKAGED=1` only when testing an exact packaged profile; a
mismatch then fails. Otherwise mismatches are reported explicitly. An opposite
patch-state match always fails, regardless of profile compatibility.

Useful compiler/runner pairs include x86_64/i386, AArch64, ARMv7 (`-marm` and
`-mthumb`), RISC-V64 (`-mno-relax`), PowerPC64LE, s390x, and MIPS32/64 in both
byte orders. Use the corresponding cross-tool prefix and sysroot, not the host
libraries. Dynamic symbol names may legitimately remain after `strip`, notably
on MIPS; the invariant is removal of `SHT_SYMTAB`, not absence of all Brotli text.
LoongArch source/header portability requirements are documented above.

### Runtime fixtures

These explicit maintainer fixtures use valid compressed responses on loopback.
They test decoding routes; they do not establish CVE triggerability, deployment
reachability, or a shipped decoder's patch state. The scanner never launches
them.

- **Node:** `make verify-node-fetch` checks built-in fetch, including an identity
  header and redirect, and records calls to Node's Brotli wrapper. Use a runtime
  that provides built-in fetch; CI uses Node 24.24.0.
- **Electron:** use an independently obtained, checksum-verified runtime embedding
  Node 24.5 or newer, with OpenSSL on PATH:

  ```sh
  env -u NODE_OPTIONS -u NODE_PATH -u ELECTRON_RUN_AS_NODE \
    BROTLI_CHECKER_OUTPUT=electron-result.json \
    /path/to/Electron.app/Contents/MacOS/Electron \
    "$PWD/skills/brotli-checker/scripts/verify_electron_fetch.cjs"
  ```

- **Slack on macOS:** quit normal Slack first, then run with Node 24 or newer and
  OpenSSL on PATH:

  ```sh
  env -u NODE_OPTIONS -u NODE_PATH \
    BROTLI_CHECKER_OUTPUT=slack-result.json \
    node scripts/verify_slack_renderer.cjs
  ```

  This fixture verifies `/Applications/Slack.app`'s signature, refuses to launch
  over an existing main process, and uses a fresh temporary profile in Slack's
  standard app container. It opens a local fixture through a loopback debugging
  connection and closes the test instance. Do not add a `sandbox-exec` wrapper.

Use a focused pull request describing the affected behavior, expected result,
and validation. Never include private application artifacts or credentials.
Follow [SECURITY.md](SECURITY.md) for sensitive reports.
