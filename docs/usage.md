# Scanner guide

Run these commands from the repository root with Python 3.12–3.15. The inventory
scanners use only the standard library; source discovery uses Trailmark through
uv. Keep the skill's scripts and reference catalogs together when copying them
elsewhere.

## Scan files and supplied versions

Pass one or more files, directories, app packages, or unpacked container
filesystems. With no paths or version flags, the scanner checks the current
directory.

```sh
python3 skills/brotli-checker/scripts/brotli_inventory.py /path/to/source /path/to/app --json
```

Without `--json`, output is a plain-language result with next steps. JSON includes
per-copy patch evidence, build/shipment/reachability status, coverage gaps, and a
`user_summary`. Text output escapes paths and control characters; JSON preserves
the original labels as escaped strings. A `!` separates an archive member from
its container; that label is not a filesystem path.

To assess an upstream version obtained separately:

```sh
python3 skills/brotli-checker/scripts/brotli_inventory.py --node-version 24.22.0
python3 skills/brotli-checker/scripts/brotli_inventory.py --brotli-version 1.1.1 --json
```

Both flags can be repeated. They do not discover installed versions or associate
a version with a copy found in the scan. Supply the embedded Brotli version,
not a wrapper package's version. Vendor backports can fix an older release;
ambiguous versions remain unknown. End-of-life Node branches receive upgrade
advice while their decoder patch status remains unresolved. Rules come from the
dated [advisory snapshot](../skills/brotli-checker/references/advisory.md).

### Main scanner exit codes

| Exit | Meaning |
| --- | --- |
| 0 | Reported items meet a known source or upstream-version fix rule, with no recognized scan gaps. |
| 1 | Affected source/code or potentially affected source/version evidence was found. |
| 2 | Invalid arguments or code-reference catalog. |
| 3 | Review is needed: no matches, unresolved candidates, fixed-code-only evidence, or scan gaps. |

Affected evidence takes precedence over gaps: exit 1 can include incomplete
coverage. Inspect the JSON in every case. Fixed evidence for one copy cannot
clear another, and exit 0 does not establish that the running app is fixed.

## Detection and traversal

The scanner compares decoder files with reviewed source fingerprints, checks
modified C decoder patterns, and collects dependency names and binary indicators.
It also records fetch/Undici references in JavaScript and TypeScript, including
source locations. Those references are heuristic leads: browser bindings, custom
functions, and unused dependencies can match. Computed or bundled calls can be
missed. See the [Node/fetch guide](../skills/brotli-checker/references/reachability.md#nodes-built-in-fetch)
to investigate the actual runtime and input path.

Language-scoped imports and decoder API references are also collected as
`decoder_source_candidate` findings, with line/column locations and a bounded
sample of matches. These cover Python, JVM source, .NET source, Rust, Go,
Ruby, PHP, and JavaScript/TypeScript integrations. An `implementation_hint`
describes the expected upstream family, not the selected implementation: local
modules, aliases, package replacements, compatibility runtimes, and build flags
can change the provider. Every such lead remains `unknown` even alongside a
separately supplied fixed Brotli version.

See the [ecosystem guide](../skills/brotli-checker/references/ecosystems.md)
for concrete native bindings, runtime decoders, independent ports, and WASM
examples. Trace the import to the resolved package/runtime, shipped decoder,
and input owner. Do not apply C library release rules to a wrapper's version or
an independent implementation. Source collection is lexical, not binding or
data-flow analysis; computed imports, generated code, renamed local wrappers,
and unrepresented language syntax can be missed. Use reviewed aliases with
source discovery's `--symbol` option when following call paths.

Exact source matching also includes independently reviewed Go and Rust
block-switch error-handling fixes: Go `andybalholm/brotli` v1.2.7 and Rust
`brotli-decompressor` 6.2.0, with recorded pre-fix source revisions. Findings
retain the implementation and upstream fix, and explicitly do not infer the C
advisory's impact. A modified source file or dependency declaration does not
inherit that exact-source verdict. See [fingerprint provenance](../skills/brotli-checker/references/advisory.md#analogous-independent-port-fixes).

Independent-port exact matches use `affected_port_source` (exit 1) or
`fixed_port_source` (exit 0 only when no other unresolved evidence/gaps remain).
A report containing only those matches has `cve: null` and a port-specific result
and summary, rather than assigning the C CVE to the port. Mixed reports retain
each finding's implementation and issue scope; one fixed file never clears
another unresolved or affected copy.

Source and dependency evidence retains at most 20 matches per file, with explicit
`matches_truncated` flags. A truncated dependency `matching_lines` count is a
lower bound, marked by `matching_lines_is_lower_bound`. Structured-parser depth
failures or traversal limits produce incomplete evidence and a coverage gap.
Complex interpolation, nested template syntax, and generated bindings still
require manual review; this is not a complete language parser.

Hidden folders, dependencies, and build outputs are included; `.git` is excluded.
Symlinks are skipped. A filesystem alias adds no gap when its resolved target was
checked directly among the supplied roots; unchecked targets and archive links
remain gaps.

ZIP-family archives (including JAR, WAR, and wheel), TAR, gzip, bzip2, XZ,
regular ar/DEB, RPM/cpio, zstd, and OCI/Docker save images are
recognized by content signatures and filename hints. Renamed archives and
extensionless container layers are supported. Members are inspected without
extracting their paths onto the filesystem. Sequential expansion may spool data
to temporary storage for random access; set `TMPDIR` to a disk-backed directory
for large inputs.

Recognized unsupported formats, including thin ar, 7z, RAR,
SquashFS/Snap/AppImage, and ASAR, produce gaps; supply unpacked files. An
ELF-prefixed AppImage keeps its outer ELF evidence and also reports the opaque
payload gap. The scanner does not extract these formats. Unrecognized encodings
can be missed. OCI/Docker save traversal applies whiteouts to reconstruct each
final image filesystem; historical layer entries are not called shipped.

Dockerfile/Containerfile names, dotted variants such as `Dockerfile.production`,
and `.bzl` files use the existing dependency-declaration analysis. Their matches
are leads only: they do not establish that a package was selected, built, shipped,
or loaded at runtime.

Additional dependency inputs include Python setup/Pipfile and requirements
variants, Ruby Gemfile/gemspec files, Composer manifests/locks, and .NET project,
NuGet, and dependency metadata. These records are dependency leads, not proof
that the named code is installed or selected. Runtime-provided APIs such as
`.NET BrotliStream` need not have a Brotli package declaration at all.

### Resource limits

| Option | Main scanner default |
| --- | --- |
| `--max-file-bytes` | No regular-file/input-member byte cap |
| `--max-total-bytes` | No cumulative input-byte cap |
| `--max-files` | 50,000 files, symlinks, and archive members |
| `--archive-depth` | Two nested containers; accepts 0–5 |
| `--max-expanded-bytes` | 8 GiB per member or expanded stream |
| `--max-total-expanded-bytes` | 64 GiB cumulative expansion |
| `--max-text-bytes` | 128 MiB per source/manifest text analysis |

Use byte counts for byte-limit flags. Total-input accounting includes containers,
expansion, and members, rather than internal read calls. A text-analysis limit
records a gap without suppressing binary inspection. Larger limits increase
resource use; scanning smaller relevant roots can be easier to review.

JSON records applied limits and total, retained, and omitted gap-detail counts.
At most 200 gap details are retained; omitted paths cannot be recovered by
switching output formats. `archives_attempted` counts inspection attempts;
`archives_opened` counts successful opens, even if later member reads fail.

## Discover source callers with Trailmark

After inventory identifies relevant source, collect a call neighborhood for
decoder and fetch APIs:

```sh
uv run --script skills/brotli-checker/scripts/brotli_source_discovery.py \
  /path/to/source > discovery.json
```

The script pins Trailmark 0.10.0. First use may download its dependencies and
parser grammars. It parses source without importing or executing the target.
Choose a relevant source subtree: limits bound caller traversal and output,
not initial parsing. Keep output outside the inspected tree.

When upgrading to Trailmark 0.10, refresh stored C-family node IDs and configured
entrypoints. IDs now include escaped filename extensions: `app:serve` becomes
`app\.c:serve` for `app.c`. Use TOML literal strings for IDs containing backslashes.

JSON includes candidate callsites, caller nodes and edges, entrypoint tags,
resolution/confidence, parser diagnostics, and truncation. Follow these locations
in source to review bindings, input ownership, and build selection. This report
does not change the inventory's patch verdict or establish runtime reachability.
Repository-configured links and entrypoints are declarations to verify.

For a source-reviewed alias or wrapper, add `--symbol download` (repeatable).
This searches its exact name without claiming it resolves to fetch or Brotli.
Use `--language c` or `--language javascript,typescript` to narrow parsing.
Defaults retain up to 32 candidates, 128 caller nodes, 256 call edges, six caller
levels, and 100 parser diagnostics; see `--help` to adjust these limits.

Exit 0 means collection completed, 3 means incomplete evidence, and 2 means
invalid arguments. Neither a successful exit nor an empty neighborhood establishes
that a decoder is fixed or unreachable. Trailmark excludes dependency, build,
and hidden directories and can omit top-level JavaScript calls; keep the broader
inventory and manual review. See the
[source review workflow](../skills/brotli-checker/references/reachability.md#trailmark-source-discovery)
for known gaps and how to interpret graph evidence.

Unavailable grammars and language-provider failures produce an incomplete JSON
report with a `discovery_error` gap. Resolve that setup/download failure before
interpreting the call neighborhood; missing parser evidence is not a negative result.

## Compiled decoder evidence

For automatic individual-function recognition and bounded analysis, run:

```sh
uv run --python 3.14 --extra flirt --extra analysis python skills/brotli-checker/scripts/brotli_inventory.py \
  /path/to/application --json
```

`--flirt-references PATH` selects a trusted custom bundle and implies `--flirt`.
Both inventory CLIs enable FLIRT by default; `--no-flirt` explicitly opts out. FLIRT reports function offsets and
compatible source profiles while leaving patch state independent; a fixed-source
signature is not a fixed-binary verdict. Missing applicable backends, unsupported
targets, ambiguity, and work limits appear as coverage gaps. Python 3.15 supports
the core scanner but not the pinned FLIRT backend. See the
[FLIRT guide](../skills/brotli-checker/references/flirt.md) for strict format scope,
generation, interpretation, and copied-skill commands.

Binary recognition now has a separate `detection_status`: reviewed code matches,
stable decoder-table matches, defined symbols, imports, weak strings, and no
recognition are distinct. The full 704-entry command table or all three
code-length tables can recognize stripped and LTO builds without matching a
compiler-specific code reference. `decoder_tables_detected` reports exact data
offsets (and ELF virtual addresses), not a patch verdict. The main scanner
reports "Brotli decoder tables detected; patch review required" and retains exit
3 unless stronger affected evidence applies. A nonmatch is not proof of absence.
See [stable signatures and their validation](../skills/brotli-checker/references/binary-signatures.md).

`recognition.backport_markers` records complete sets of block-switch error
strings introduced with the fix, in the 1.0.x or 1.1+ spelling. These can flag
a possible vendor backport despite an old decoder version. Reports then show
"Possible Brotli backport needs verification"; the version warning retains exit
1. Strings alone cannot prove the control-flow fix or clear other copies.
Use the recorded offsets to inspect error propagation and verify vendor build
records. Missing markers do not prove that a build is affected.

ELF signatures are restricted to load segments. PE/Mach-O/Wasm signatures use
validated loader data ranges or data initializers, with independent universal
slices. Resource/certificate/custom-section lookalikes are excluded. This does
not establish executable use or patch state. Malformed layout scoping reports a
coverage gap instead of silently treating the binary as fully inspected.

The main scanner includes code matching for ELF32 and ELF64 executables and
shared libraries in supported byte orders. It compares compiled decoder text
with reviewed references, masking supported relocation fields and documented
linker instruction rewrites. Complete references require every executable object
section, including split hot/cold sections and compiler thunks. Scope-aware
references for `-ffunction-sections` instead require every emitted section for
the literal, command, and distance block-switch paths, their safe variants, and
normal/safe command processing. Any separately emitted related helper, clone, or
cold section recognized by those role patterns or by
`DecodeBlockTypeAndLength` is required too; unrelated public decoder APIs are
not.

Scope-aware matches report `code_scope=patch_bearing_sections_v1`, the mapped
`patch_functions` and positional `section_functions`, and method
`relocation_masked_patch_sections`. Reference generation rejects a missing,
malformed, or over-budget required role. All retained fragments from one
reference must match before its affected/fixed state is reported. Sections can
move independently; their association with one decoder copy and their relocation
targets are not verified. Matching uses executable load segments, so stripping
symbols or removing section headers from the linked artifact does not prevent a
match. Evidence includes source/object hashes, compiler flags, reference state,
scope, and file offsets.

The packaged catalog contains 432 references for Brotli 1.0.9/1.0.10,
1.1.0/1.1.1, and 1.2.0/1.2.1. It preserves all 336 prior references unchanged,
adds 24 complete LoongArch GCC references, and adds 72 scope-aware
`-ffunction-sections -fdata-sections` references for linker-GC builds. The final
population is 360 complete and 72 scope-aware references. Each toolchain set
covers `-O2` and `-O3` with PIC and non-PIC profiles:

| Architecture | Toolchain / additional options |
| --- | --- |
| x86-64 | GCC 14.2.0, including scope-aware linker-GC profiles |
| x86 | GCC 14.2.0 |
| AArch64 | GCC 14.2.0 and GCC 16.2.1, including scope-aware linker-GC profiles for both |
| ARMv7 ARM and Thumb | GCC 14.2.0, `-marm` / `-mthumb` |
| RISC-V64 | GCC 14.2.0, `-mno-relax` |
| PowerPC64 little-endian | GCC 14.2.0 |
| s390x (big-endian) | GCC 14.2.0 |
| MIPS32/64, little- and big-endian | GCC 14.2.0, `-EB` for big-endian |
| LoongArch64 | GCC 14.2.0 and Clang 19.1.7, `-mno-relax`; portability details below |

LoongArch references apply the `BROTLI_MODEL` header guard from upstream
[e230f47](https://github.com/google/brotli/commit/e230f474b87134e8c6c85b630084c612057f253e)
for 1.2.0/1.2.1. The GCC profile uses the Debian LoongArch sysroot; the Clang
profile uses AArch64 LP64 glibc headers for C declarations. Decoder source is
unchanged; `build_note` and `headers_sha256` record the compiler, sysroot,
portability input, and `-mno-relax`. These profiles do not establish coverage
for other LoongArch toolchains/sysroots.

The scope-aware profiles were checked with valid one-shot and streaming decoder
fixtures across all six releases and four optimization/PIC profiles: 24 AArch64
GCC 14, 24 x86-64 GCC 14, and 24 AArch64 GCC 16 cases. Each case checks
normal, stripped, and section-header-free artifacts, paired affected/fixed
references, and a version-only link where garbage collection removes every
required patch role. The 24 LoongArch GCC 14 complete-reference cases received
the same normal runtime/artifact checks without the linker-GC option. These are
profile-specific acceptance results, not compiler-independent coverage.

Linker CPU erratum fixes and inserted veneers can also leave these compiler
profiles unmatched, depending on code placement (including Cortex-A8/A53 fixes).
Custom x86 builds using older non-relaxable GOT relocation types can miss linker
rewrites too. Unmatched code remains unknown; compiler identity alone does not
guarantee a match.

ELF class and byte order are part of reference identity. RISC-V32 and big-endian
PowerPC64 parsing is supported, but they need additional trusted references.
A target absent from the selected catalog produces an explicit coverage gap.
The gzip catalog is bounded to 64 MiB after decompression; plain JSON catalogs
remain accepted.
Both inventory commands accept `--code-references compiled-references.json` to
replace the packaged catalog. See [reference generation](../CONTRIBUTING.md#compiled-references).

| Binary patch status | Interpretation |
| --- | --- |
| `vulnerable_code_match` | Affected reference decoder text matched. |
| `fixed_code_match` | Fixed reference text matched; other copies remain unresolved. |
| `mixed_code_matches` | Both affected and fixed reference text matched. |
| `potentially_vulnerable` | A statically read version precedes its branch fix; verify vendor patches. |
| `not_assessed` | No patch classification; the main scanner uses `unknown`. |

Matching establishes code identity within the checked scope. Different compilers,
flags, LTO, unrepresented split-section layouts, linker relaxation, or alternate
backports can remain unmatched. Packaged post-link profiles cover only the qualified
Windows LTCG and Apple ThinLTO transformations. Those profiles keep exact direct-call
bytes and require all patch roles at one reviewed relative layout; ordinary masked
profiles do not establish that independently matched sections belong to one decoder
copy. A code match does not establish runtime linkage, reachability, or that every
copy is fixed. A fixed-only match remains review-required.

On unmatched ELF inputs, metadata distinguishes defined decoder APIs from imports
and reads supported constant-return `BrotliDecoderVersion` functions without
executing them. Old versions support an update warning; a fixed version never
clears a binary. Missing symbols or unsupported instruction forms leave the
version unresolved. PE, Mach-O, and relocatable objects are not classified by the
code matcher.

### Binary rollout inventory

For artifact hashes and rollout tracking, use the separate JSON-only command:

```sh
python3 skills/brotli-checker/scripts/brotli_binary_inventory.py \
  /path/to/installations /path/to/unpacked-image > binary-inventory.json
```

Keep output outside the scanned roots. This command reports recognized native
formats even without Brotli indicators and reuses archive traversal and gap
reporting. Format headers and strings are leads; they can represent imports or
incidental text. Static libraries are inventoried as whole files, without
parsing their objects.

For exact whole-artifact identity, add `--catalog known-artifacts.json`. The
catalog maps lowercase SHA-256 digests to nonempty labels:

```json
{
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": "example service build, pending rebuild"
}
```

Replace the example digest with a hash from a trusted release artifact or build
record. Labels are supplied by the catalog and are not verified. Identity
matching covers complete files or archive members, including files without
recognizable Brotli strings; it does not identify a library embedded in a larger
executable or a rebuilt artifact.

Binary JSON schema 2 records candidate evidence, content hashes for fully read
candidates, optional catalog labels, and gaps. Unreadable or limited named
candidates can have null hashes. Large regular files use sparse offset reads for
ELF analysis and a streamed full-file pass for SHA-256, without copying or mapping
the whole file. Detected input mutation makes the result incomplete.

This command defaults to 100,000 files/members and two archive levels, with the
same input/expansion byte limits as the main scanner. Its exits differ:

| Exit | Meaning |
| --- | --- |
| 0 | No candidates and no reported gaps. |
| 1 | Inventory candidates, including fixed matches. |
| 2 | Invalid arguments or catalog. |
| 3 | Coverage gaps, even when candidates were found. |

It does not move or quarantine files. Before acting on inventory, resolve package
ownership and dependencies and recheck the containing artifact's hash.

### Review unresolved compiled code

To collect bounded disassembly for a relevant unresolved ELF, use a trusted host
`objdump`:

```sh
python3 skills/brotli-checker/scripts/brotli_binary_triage.py /path/to/application > triage.json
```

When a prior inventory JSON contains graph, FLIRT, or exact-code evidence for a
stripped target, bind selection to that report instead of copying offsets:

```sh
python3 skills/brotli-checker/scripts/brotli_binary_triage.py /path/to/application \
  --analysis-report /path/to/inventory.json > triage.json
```

The report must have a valid evidence envelope and an artifact SHA-256 matching
the target. Selected ranges are independently checked against executable ELF
mappings. Reported names and patch-status fields do not select ranges or become
a triage verdict.

The helper selects block-switch/command-processing symbols, falling back to
decoder entry points. For stripped code, explicit address or file-offset ranges
require trusted map/link or scanner evidence; see `--help`. It hashes the input
and records commands, selected ranges, fragment identities, truncation, and gaps.
Only bounded code fragments are copied for disassembly. The target is never
loaded or executed. The host `objdump` must support the target architecture.
ARM Thumb symbols select Thumb decoding automatically; for a trusted explicit
Thumb range add `--thumb`. An architecture/tool mismatch leaves collection incomplete.
The function graph has bounded built-in AArch64 and RISC-V decoders. RISC-V
supports base PC-relative/absolute address pairs and direct jumps, plus compressed
direct jumps only when the ELF `EF_RISCV_RVC` flag permits them; indirect targets
remain gaps.
MIPS raw disassembly currently accepts classic MIPS32r2/MIPS64r2 selected from
ELF ISA flags, including ELF32 N32 with MIPS64r2. MIPS16, microMIPS, other ISA
revisions, vendor-machine/ASE flags, and incompatible symbol-declared modes
remain explicitly incomplete; they are not decoded using a guessed r2 mode.

Exit 0 means evidence collection completed; exit 3 means it is incomplete.
Neither is a patch verdict. Review affected and fixed control flow, including
invalid-switch handling and status propagation through callers. Keep model
interpretation separate from exact code matches and preserve unknown status
when relevant paths are missing. Follow the
[binary review workflow](../skills/brotli-checker/references/reachability.md#bounded-binary-patch-triage).

## Automatic defensive analysis

FLIRT is now enabled automatically; use `--no-flirt` for an explicit speed/coverage
tradeoff. In the repository, run the full profile with:

```sh
uv run --python 3.14 --extra flirt --extra analysis python \
  skills/brotli-checker/scripts/brotli_inventory.py /supplied/app --json
```

See [structured analysis](../skills/brotli-checker/references/analysis.md) for
`--deployment-root`, `--debug-file`, `--sbom`, `--vendor-snapshot`, `--no-xrefs`,
`--sarif`, `--baseline`, and `--fail-on`. These options also apply to the binary
inventory CLI. Reports bind scanner inputs and keep package/provider evidence
separate from patch state. No target or loader is executed.

## Additional defensive evidence

These features keep recognition, patch status, and runtime observations separate.
They do not execute the target or fetch evidence implicitly.

- Reviewed native post-link profiles associate every required role with one exact
  relative layout. One fixed component does not clear other copies.
- Reviewed Wasm modules are matched automatically, independently of `--no-flirt`.
  Qualified complete module/non-custom-section identity can establish patch state;
  function populations and partial fingerprints only identify leads.
- `--debug-symbols packet.json --debug-file companion` accepts PDB or per-slice
  Mach dSYM exports. Use the trusted export helpers in the repository's `scripts/`
  directory; symbols and source lines alone never prove a fix.
- `--graph-triage triage.json` reuses bounded output from
  `brotli_binary_triage.py`. It binds target and fragment bytes and rejects
  invented instruction targets. Unsupported semantics remain gaps.
- `--runtime-trace trace.json` imports explicitly supplied binding/call observations.
  Exact namespace/path/hash joins do not authenticate the collector or establish
  attacker control. See the [runtime evidence schema](../skills/brotli-checker/references/runtime-evidence.md).
- `--jsf signed-bom.json --jsf-policy trust.json` verifies the supported
  CycloneDX Ed25519/JCS profile with explicit freshness policy.
- `--sigstore-bundle bundle.json --sigstore-trust-config trust-config.json
  --sigstore-policy policy.json --sigstore-verifier /absolute/sigstore` uses the
  isolated maintained offline verifier. See [attestation policies](../skills/brotli-checker/references/attestations.md)
  for installation and trust configuration. Signatures authenticate claims, not
  the truth of a claimed fix.

Every supplied document is captured once and identity-bound into the report.
Missing, ambiguous, stale-under-policy, malformed, or resource-limited evidence
is not silently treated as successful analysis. Development-only LLVM/LIEF
comparison is described in [parser assurance](../skills/brotli-checker/references/parser-assurance.md).
