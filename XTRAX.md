# XTRAX — working reference

`xtrax` is a CLI toolkit for Java `.jar` files: it fingerprints the obfuscator (brand rules
plus a bounded, family-independent transform inventory), inspects archive layout and loaders,
decompiles with a 4-engine JVM cascade (illegal class names such as `*cerium/...` are sanitized
into a rewritten jar before engines run and translated back at merge), rewrites illegal JVM names
into legal Java identifiers, verifies the result with `javac`, applies declarative bytecode patch
rules, evaluates pure static string decryptors, rewrites proven-constant decryptor call sites to
`ldc` plaintexts, linearizes acyclic dispatcher-flattened methods (`deflatten`), and can dump
loaded class bytes from a sandboxed run. Every
command prints one JSON object on stdout; every cacheable stage is individually addressable and
content-hash cached.

The project was renamed from `mt`. The old `C:\Users\Daniel\Downloads\jarforge-mt`
folder is a read-only snapshot from before the rename; do not develop there.
The Python driver version constant still reads `0.1.6` (`paths.DRIVER_VERSION`), while
`pyproject.toml` and the Rust crate declare `0.2.0`.

Main working tree: `C:\Users\Daniel\Downloads\jarforge`.

---

## 1. Repo layout

```
xtrax/
  xtrax.py                 entry point: python xtrax.py <command> [options]
  xtraxlib/
    cli.py                 argparse front end, JSON emission, all subcommands
    paths.py               filesystem layout, tool registry, versions
    cache.py               hash-keyed stage cache (meta.json key, wipe on mismatch)
    util.py                subprocess runner, sha256, JSON IO
    classfile.py           class-file constant-pool/attribute parser
    fingerprint.py         stage 1: archive + bytecode fingerprint (+ transforms inventory)
    transforms.py          bounded deterministic transform detectors feeding generic fallback
    zip.py                 shared zip edge cases: dupes, unsafe names, MR precedence, module-info
    unpack.py              stage: loader/packer/archive-layout inspection
    patch.py               stage: declarative bytecode patch engine
    decrypt.py             stage: static string-decryptor evaluation (interpreter + JVM harness)
    rewrite.py             stage: proven-constant decryptor call sites -> ldc plaintexts
    deflatten.py           stage: acyclic dispatcher-chain linearization (refuses cyclic/stackmap)
    dump.py / sandbox.py   stage: sandboxed class dump via the xtrax.dump agent
    decompile.py           stage: parallel engine cascade + per-class merge (+ illegal-name sanitization)
    matrix.py              coverage-matrix harness over corpus/matrix/manifest.json
    normalize.py           stage: illegal JVM name -> legal Java identifier rewrite
    verify.py              stage: javac verify via DiagCompile + diagnostic classifier
    updater.py             signed update manifest verify / stage / rollback (Ed25519)
    mcp.py                 MCP stdio server + background job registry
    progress.py            activity log helper used by the stages
  rules/fingerprint.json   15 marker rules, rules version 1
  java/DiagCompile.java    batch javac helper (javax.tools), compiled .class next to it
  src/*.rs                 Rust driver: main.rs, fingerprint.rs, classfile.rs, zip.rs, sha256.rs, ui.rs
  Cargo.toml               crate xtrax 0.2.0; deps flate2 1.1, serde_json 1.0
  tests/                   20 pytest files + conftest.py (329 collected items, §5)
  progress_server.py       live dashboard server (serves progress.html + /api/status)
  progress.html            dashboard UI
  xtrax.html               old design mockup only; not wired to anything
xtrax.cmd                  repo-root Windows shim -> runs xtrax\xtrax.py with Python 3.11
scripts/                   make_fixtures.py (generated matrix fixtures), fetch_fixtures.py (download lock)
corpus/                    synthetic license-check client: src, plain/branchlock/skidfuscator jars,
                           configs (branchlock.json, patch-plain.json)
corpus/matrix/             matrix harness manifests: manifest.json (3), generated/ (11, jars gitignored),
                           download.json (8 pinned real-world fixtures)
tools/                     local JDKs and toolchain (gitignored)
vendor/                    tool jars and unpacked upstream sources (gitignored)
work/                      cache/ + runs/ + probe artifacts (gitignored)
docs/                      evidence JSONs and mockup PNG
```

---

## 2. Entry points and CLI

```
xtrax.cmd <command> ...            (repo root; resolves Python 3.11)
python xtrax.py <command> ...       (from repo root or xtrax/)
```

Global options go **before** the subcommand: `--verbose` (progress lines on stderr) and
`--out <file>` (also write the JSON payload to a file).

| Command | Flags | What it does |
|---|---|---|
| `info` | — | Resolved tools, discovered JDKs, selected javac, root/work/cache paths. |
| `scan <jar>` | `--no-cache` | Fingerprint stage. Writes `work/runs/<sha16>/fingerprint.json`. |
| `unpack <jar>` | `--extract`, `--no-scan`, `--no-cache` | Loader/packer/archive inspection. `--extract` extracts embedded archives, opaque/high-entropy/script entries into `work/runs/<sha16>/unpack/extracted/`. |
| `patch <jar>` | `--rules <json>` (required), `-o/--output <path>`, `--no-cache` | Apply patch rules; default output `work/runs/<sha16>/patch/<stem>-patched.jar`. |
| `decompile <jar>` | `--engine auto\|vineflower\|cfr\|procyon\|jadx`, `--no-scan`, `--no-cache` | Run the engine cascade, normalize, verify each engine, merge per class. |
| `normalize <jar>` | `--engine auto\|vineflower\|cfr\|procyon\|jadx`, `--dir <src-dir>`, `--no-scan`, `--no-cache` | Normalize a cached engine tree, or `--dir` tree into `work/runs/<sha16>/normalize/src`. |
| `verify <jar>` | `--dir <src-dir>`, `--no-scan`, `--no-cache` | Compile a source tree (default `work/runs/<sha16>/src`) against the jar. |
| `run <jar>` | `--engine ...`, `--rules <json>`, `--no-scan`, `--no-cache` | Scan -> unpack -> patch (only when `--rules` given) -> decompile, returned as one summary object with `stages` listing what actually ran. It does not call `normalize`/`verify` as top-level stages (the decompile cascade verifies internally). |
| `decrypt <jar>` | `--no-cache` (accepted; result is never cached) | Evaluate pure static string decryptors, facts report only. Writes `decrypt.json`, always with `"cached": false`. See §3. |
| `rewrite <jar>` | `--out-jar <path>`, `--no-cache` | Evaluate decryptors, then replace proven-constant call sites with width-preserving `ldc` + nop padding. Writes `rewrite.json`; output defaults to `work/runs/<sha16>/<stem>-rewritten.jar`. |
| `deflatten <jar>` | `--out-jar <path>`, `--no-cache` | Linearize acyclic dispatcher-flattened methods into an output jar; cyclic/StackMapTable/interior-target methods are refused with counted reasons. Writes `deflatten.json`; output defaults to `work/runs/<sha16>/<stem>-deflattened.jar`. |
| `dump <jar>` | `--main-class`, `--timeout`, `--out-dir`, `--require-ack`/`--ack`, `--no-cache` | Run under the dump agent in the sandbox harness and collect loaded class bytes. See §3. |

**JSON contract:** exactly one JSON object on stdout per command. Exit `0` means the stage
returned a payload; exit `1` means it could not run, and stdout carries
`{"stage": "<command>", "error": "<message>"}` (no traceback on stdout). Cached payloads
carry `"cached": true`.

**Cache layout:** `work/cache/<first 2 hex>/<sha256>/<stage>/`, with `meta.json` holding
the key (jar sha + stage name + stage params + size/mtime identity of every tool). A key
mismatch wipes that stage directory before rerunning. Stage dirs: `fingerprint`, `unpack`,
`patch`, `decompile-<engine>`, `normalize-<engine>`.
Per-jar artifacts live under `work/runs/<sha256[:16]>/`: `fingerprint.json`, `unpack.json`,
`patch.json`, `decrypt.json`/`rewrite.json`/`deflatten.json` (never cached), `dump.json`, `normalize-<engine>.json`,
`decompile.json`, `chosen.json`, `src/` (merged tree), `verify.json`.

**Stage versions** (measured from the modules):

| Constant | Value |
|---|---|
| `decompile.PIPELINE_VERSION` | 2 |
| `normalize.MAP_VERSION` | `"1"` (`normalize.REVISION = "2"`) |
| `patch.PATCH_VERSION` | `"1"` |
| `unpack.UNPACK_VERSION` | `"1"` |
| `paths.TOOLSET_VERSION` | `"2"` |
| `paths.DRIVER_VERSION` | `"0.1.6"` |
| `rules/fingerprint.json` version | 1 |
| `transforms.TRANSFORMS_VERSION` | 1 |
| `decrypt.DECRYPT_VERSION` | 1 |
| `rewrite.REWRITE_VERSION` | 1 |
| `deflatten.DEFLATTEN_VERSION` | 1 |
| `dump.DUMP_VERSION` | 1 |

---

## 3. Pipeline stages — what each really does

**scan / fingerprint (`fingerprint.py`).** Reads the zip directory and parses every class
constant pool (no class executed, no network). Emits archive counts, class-version
histogram/`newest_major`/`newest_jdk`, name-shape metrics, class-structure metrics
(synthetic classes/methods, `source_file_ratio`, `clinit_ratio`, throwable supers, long and
encrypted strings), tags (`encrypted-class-entries`, `nested-archive`, `custom-classloader`,
`loader-named`, `native-methods`, `numeric-rename`, `short-name-rename`,
`root-package-dump`, synthetic-class/method, string tags), marker evidence against
`rules/fingerprint.json`, a `transforms` inventory block, and a verdict
`{family, label, confidence, markers}`. Fallback order when no brand rule fires:
`encrypted-loader` 0.55, then `custom-loader` 0.45, then `generic-obfuscated` (below),
then `renamed` 0.35, else `unmarked` 0.2. 15 marker rules exist (zkm, qprotect, allatori,
stringfog, branchlock, skidfuscator, bozar, scuti, jnic, radon, dasho, superblaubeere27,
alpheratzteam, paramorphism, proguard); only plain, Branchlock and Skidfuscator have corpus
jars. The `jnic` rule is narrowed to `JNICLoader` substrings plus a `JNIC` class-name
prefix — the bare `JNIC` token was removed after it false-positived on Kotlin's
`LZ4HCJNICompressor` (see the `source` field in `rules/fingerprint.json`).

**transforms inventory (`transforms.py`, inside scan).** Family-independent technique
detectors over each effective class's constant pool and method bytecode: `encrypted-strings`,
`string-decoding` (XOR/switch static decryptors), `control-flow-flattening`,
`junk-dead-blocks`, `opaque-predicates`, `identifier-mangling`, `reflection-indirection`,
`custom-classloader`, `encrypted-entries`, `anti-decompile`. Weighted scores (capped at 1.0)
feed a `generic-obfuscated` verdict at score >= 0.45 (`GENERIC_THRESHOLD`); its verdict
confidence is `min(0.8, 0.3 + 0.5 * score)`. Sampling is deterministic (sorted by class name)
and bounded by `MAX_CLASSES` 5000 and `MAX_CODE_BYTES` 64 MiB; hitting a bound — or meeting
unreadable/unparseable input — sets `truncated: true` in the block instead of silently
sampling less. Nothing is executed. The Rust scan does not emit this block (§4).

**unpack (`unpack.py`).** Inspects archive layout and class constant pools: encrypted /
non-class `.class` entries, nested archives, opaque resources (unknown suffix), high-entropy
resources (256 KB entropy sample), executable script entries, class loader classes and
`defineClass` references, native methods, Fabric mixin metadata. Verdict: `encrypted-loader`
0.88, `nested-loader` 0.82, `custom-loader` 0.8, `nested-archive` 0.68, `script-bearing` 0.55,
`native-code` 0.5, `fabric-mixin` 0.42, `plain` 0.2. Optional `--extract` copies entries
out (bounded: 64 MB per insight, 512 MB extraction cap); it does **not** decrypt, decompile
or execute anything.

**patch (`patch.py`).** JSON rules with two kinds:
- `method_body` — replaces a method's Code body with hex `replacement` (max 65535 bytes).
  Fields: `class`, `method`, `descriptor`, `replacement`, optional `pattern` (current body
  must equal it), `max_stack`/`max_locals` (default preserve originals), `keep_code_attributes`
  (default false). When false, **all Code sub-attributes are dropped** — including
  StackMapTable, LineNumberTable, LocalVariableTable — because their offsets describe the old
  code. No StackMapTable is generated, so every `method_body` replacement is pre-flight checked
  by `validate_replacement_code` (raises `RuleError`, a `ValueError`): it decodes the full
  opcode length table (incl. `wide` and aligned `tableswitch`/`lookupswitch`), rejects
  truncated/unknown/reserved opcodes and branch targets that miss instruction boundaries, and
  rejects control-flow opcodes (`if*`, `goto(_w)`, `jsr(_w)`, `ret`, `ifnull`/`ifnonnull`,
  switches) unless `keep_code_attributes: true`. Straight-line bodies (`04ac`, branches via
  `athrow`, `ldc*`, `invoke*`, ...) pass without it.
- `string_constant` — repoints matching `CONSTANT_String` entries at a fresh `CONSTANT_Utf8`
  holding `to` (max 65535 modified-UTF-8 bytes); other users of the old Utf8 are untouched.
  Fields: `from`, `to`, optional `class`, optional `entry`, optional `limit`.

Result carries `applied[]` (rule, class, original code hex/limits or original string+CP
indices, patched values), `skipped[]`, `missed[]`, `errors[]`, `applied_count`,
`missed_count`, `skipped_count`, `error_count`, `changed_classes`, `changed_entries`,
`patched_jar`, `patched_sha256`, `status`, `ok`, `signature_entries`, `signature_invalidated`.
Every non-applied record carries `outcome: "missed" | "skipped"`; `skipped_count` counts only
skipped-by-design (`no_change`, `limit_reached`, or a miss on an `"optional": true` rule).
`status` is one of `error|missed|empty|noop|applied` and `ok` is true only for `applied`/`noop`:
zero rules -> `empty`, `ok: false`; any miss -> `ok: false`, `status: "missed"` (the applied
subset jar is still written). The engine is signature-aware only in detection: it lists
top-level `META-INF` signature entries (`.SF/.RSA/.DSA/.EC/SIG-*`), sets
`signature_invalidated: true` only when bytes actually changed, and warns on stderr — it does
not update digests or re-sign, so a patched signed jar's signature no longer verifies.

**decrypt / rewrite (`decrypt.py`, `rewrite.py`).** `evaluate(jar)`
(exposed as the `decrypt <jar>` CLI command, §2) harvests pure static string-decryptor candidates
via the transforms inventory and their materialisable call-site arguments, then tries two
engines per candidate in order: (1) `interpret`, a small in-process JVM interpreter for the
straight-line/loop subset (int/byte/char arithmetic, array load/store, locals, branches;
unsupported opcodes, non-whitelisted calls or budget exhaustion fail cleanly as
`supported: false` — it evaluates bytecode, jar classes never execute in-process); (2) `jvm`,
a forked sandboxed JVM harness (separate `java` process, wall-clock timeout, heap cap, killed
on timeout) that only invokes the requested decryptor methods reflectively. It returns a facts
report only (`{version, stage: "decrypt", decryptors_found, evaluated, jobs[]}`; bounds:
`MAX_CLASSES` 5000, `MAX_DECRYPTORS` 256, `MAX_CALL_SITES` 512, `STEP_BUDGET` 200000,
`JVM_TIMEOUT_S` 20, deadline `XTRAX_DECRYPT_DEADLINE_S` default 300 s). Candidate shapes include
the ZKM family (DES lookup `(IJ)`, cached `String[]` getter, `(String,int)` char[] helper,
StringBuilder builder, invokedynamic concat, bytes-to-chars) via a narrow supplemental matcher
(`_extra_decryptor_shape`) mirrored in `transforms._scan_method` for the fingerprint stage; the
cached-getter arm requires a same-class decoder call or xor witness so plain `String[]` lookups
(fabric-loader `singleCharStrings`) do not flag. `rewrite` then replaces only proven-constant
straight-line decryptor call sites with width-preserving `ldc` + nop padding and skips/counts
unknown, interior-target, and StackMapTable-unsafe sites. On the skid corpus, decrypt recovers
plaintexts including `SHA-256`, `licensed to `, `unlicensed copy`, `TRIAL`, `basic`,
`enterprise`; rewrite replaced 7 sites (javap-verified) and skipped 39 runtime-key sites.

**deflatten (`deflatten.py`).** `deflatten_jar(jar, out_jar)` linearizes methods whose body is a
dispatcher loop (switch on a state local, case blocks ending in const-state-store + goto
dispatcher) when the state graph is acyclic-through-dispatcher: blocks are emitted in successor
order with the dispatcher/state machinery removed. Refusals (StackMapTable present, interior
branch targets, misaligned handlers, unreached blocks, cyclic state graph, unmodelled stack
depth) leave the method untouched and are counted by reason in the report; nothing is partially
rewritten. Proven on a synthetic `println(42)/println(7)` chain: flattened fixture and
deflattened output both print `42,7` (`test_deflatten.py`, including a CLI roundtrip).

**dump (`dump.py` + `sandbox.py`).** `dump_jar` runs the jar under the `xtrax.dump` agent
through the sandbox harness (timeout kill-tree, output caps, env allowlist, throwaway cwd);
network isolation is honestly reported as `none-process-env-only`, not enforced. Preflight is
static-only; `require_ack=True` with `ack=False` refuses with `failure="preflight"` only when
warnings exist.

**decompile (`decompile.py`).** Engines run in parallel (one JVM per engine, `-Xmx2g`), each
over the whole jar into `decompile-<engine>/src`: Vineflower 1.12.0, CFR 0.152, Procyon 0.6.0,
jadx 1.5.7 (`jadx.cli.JadxCLI --no-res`). Timeouts: vineflower/cfr/jadx 900 s, procyon 300 s.
Procyon has no class-count cut-off in the current code. Before any engine launches, a
pre-flight guard measures the jar from its zip central directory only (`check_limits` /
`limits_from_env`): `XTRAX_MAX_CLASSES` (default 5000), `XTRAX_MAX_JAR_BYTES` (200 MB),
`XTRAX_MAX_UNCOMPRESSED_BYTES` (1 GB), `XTRAX_MAX_ENTRIES` (200000); empty/non-int/non-positive
env values fall back to the default. Over any limit it returns the normal stage shape with
`limited: true`, `ok: false`, empty `engines`, `merged.dir: null`, and a `note` naming each
tripped limit and its measured value — no engine, thread, or output dir is created.
`ENGINE_CAPABILITIES` routing then skips engines whose declared `max_major` (vineflower 65,
cfr 62, procyon 61, jadx 65) is below the jar's newest major, recording `skipped_engines`
(reason `class_major_above_engine_cap`); when *no* requested engine can read the major it sets
`capability_fallback: true` and runs them all anyway (caps are conservative routing hints —
see the evidence comments in `decompile.py`). Per-class failures are classified by
`classify_failure` from observed engine output into the closed set `unsupported_class_version`,
`out_of_memory`, `verify_error`, `timeout`, `engine_crash`, `no_classes`, `not_emitted`,
`unknown`; the report carries `failure_reasons` counts plus a `failures` list capped at 200
(`MAX_FAILURE_ENTRIES`) with `failures_truncated` overflow. Each engine's tree is normalized,
then verified; the engine record stores rc/timed_out, file counts, normalize summary, verify
summary and `source_error_files`. Illegal JVM class names (e.g. `*cerium/...`, `*sample/Hash`)
are sanitized into a rewritten jar before engines run (`sanitize_class_key` /
`build_name_sanitization` / `write_sanitized_jar`): `*sample/Hash` -> `_sample/Hash`; the report
carries `name_sanitization` and `sanitized_strings_untouched`, merge/retry indexes translate
sanitized keys back to jar keys, and string constants are never rewritten. A synthetic star jar
decompiles 5/5 classes with 0 unresolved. Merge walks jar classes in sorted order and picks the first
engine in cascade order whose normalized file for that class has **no** source errors; a
class with no clean candidate gets the least-error candidate marked as best effort; inner
classes whose outer class was chosen are skipped; the rest are `unresolved_classes`. The
merged tree is verified too. Output: `decompile.json` + `chosen.json` under the run dir.

**normalize (`normalize.py`).** Deterministic name map built from the sorted set of names in
the tree: numeric package segment `911` -> `pkg_911`, class `911$0151` -> `C911$0151`,
keywords prefixed (`Cls_`/`pkg_`), collisions suffixed `_2`...; rewrites package/import/type
references and moves files to mapped paths. It is token-map based, not scope resolution:
any token equal to a mapped name is rewritten at every occurrence; string/char literals,
comments and numeric literals are untouched. Vineflower's `_11$0000/* $VF was: ... */`
constructor rename is special-cased. Output cached as `normalize-<engine>` with `map.json`.

**verify (`verify.py`).** Partitions `*.java` files into compilable and name-invalid.
Selects the smallest discovered JDK whose version can read `newest_major` (`major - 44`,
min 8; falls back to installed JDKs), compiles the compilable files with `javac` through
`java/DiagCompile.class` against the original jar on the classpath (timeout 1800 s in the
cascade). Classifies diagnostics by compiler key into dependency vs source errors and emits
per-file counts and `source_clean_ratio` = clean / compilable. It does not compile
non-Java sources.

---

## 4. What exists around the pipeline

**Updater (`updater.py`).** Stdlib-only Ed25519 (RFC 8032) manifest signing/verification,
manifest `schema: 1` with `version`, optional `released_at`, and `components` keyed by name
(`url`, `sha256`, `size`, optional `version`). HTTPS-only manifest fetch (1 MB cap), canonical
JSON body signed into `signature`; every component is SHA-256 and size checked before files
are staged in a fresh version directory, then `current.json` is swapped atomically and the
previous pointer kept in `previous.json` for `rollback`. `XTRAX_NO_UPDATE=1/true/yes/on`
disables updates. CLI: `python -m xtraxlib.updater selftest|verify|stage|rollback`.
Selftest runs 17 deterministic checks (RFC 8032 vectors, tamper rejection, install/switch,
digest mismatch keeps current, rollback, env skip).

**MCP server (`mcp.py`).** Newline-delimited JSON-RPC 2.0 on stdio, protocol `2024-11-05`.
Run `python -m xtraxlib.mcp`. 10 tools: `xtrax_info`, `xtrax_scan`, `xtrax_unpack`,
`xtrax_run`, `xtrax_verify`, `xtrax_job`, `xtrax_classes`, `xtrax_source`,
`xtrax_engine_errors`, `xtrax_artifacts`. Stages run as background CLI jobs so a call never
blocks for minutes; jobs with the same `stage:sha256` key coalesce while active; polling
waits at most 30 s (`wait_seconds`), source slices cap at 400 lines, tool results cap at
200 000 chars.

**Rust driver (`xtrax/src/`).** Crate `xtrax` 0.2.0, deps `flate2` and `serde_json`, release
profile size-optimised (`opt-level = "s"`, LTO, strip, panic=abort). Built release binary
`xtrax/target/release/xtrax.exe` measured 485,376 bytes on 2026-12-22. Commands are
`[info, scan, ui]` (`main.rs`): `info` and `scan <jar>` cover SHA-256, zip reading, classfile
parse and fingerprint; it reads `rules/fingerprint.json` from cwd/relative paths. `ui`
(`src/ui.rs`) is an embedded std-only HTTP server bound to `127.0.0.1` (default port 8765,
`--port N`; opens a browser unless `XTRAX_UI_NO_BROWSER=1`) serving the embedded fingerprint
console page at `GET /` plus `GET /api/status` (uptime/request count), `GET /api/jars`
(`corpus/` recursive + `tools/fixtures/` top-level, capped at 200), `GET /api/manifest`
(machine-readable endpoint list), and `GET|POST /api/scan` (GET takes `?path=`; POST takes a
JSON `{"path": ...}` body, which is what the page's JS sends). The scan payload is
fingerprint-only: the Python `transforms` inventory is Python-scan-only (the Rust parity test
strips it). No decompile, unpack, patch or MCP in Rust. No raven-branded redesign is present
in `ui.rs` as read on 2026-12-22 — the page above is the current embedded console; any such
redesign is still pending.

**Matrix harness + fixture lock (`matrix.py`, `corpus/matrix/`, `scripts/`).**
`xtraxlib/matrix.py` reads a v1 manifest of fixtures with explicit per-stage expectations
(dotted paths into stage JSON, one operator each: `equals`/`not_equals`/`contains`/`min`/
`max`/`exists`), runs the real CLI per stage (auto-adding `decompile` when `normalize`/`verify`
is referenced), and writes a factual report (exit 0 only when every fixture passes).
`corpus/matrix/manifest.json` pins the 3 corpus jars (report `work/matrix/report.json`:
**3/3 passed**, generated 2026-12-22) and `corpus/matrix/generated/manifest.json` covers the
**11/11** generated fixtures built by `scripts/make_fixtures.py` (Java 8/11/17/21, modular,
multi-release, signed, nested, malformed, empty, resources-only; jars gitignored, generator
in `scripts/`). `corpus/matrix/download.json` locks 8 real-world fixtures (guava 33.4.0-jre,
kotlin-stdlib 2.1.0, asm 9.7.1, fabric-loader 0.16.10, neoforge 21.1.72 universal,
kotlin-compiler-embeddable 2.1.0, plus the local Branchlock/Skidfuscator samples) by
URL/sha256/size; `scripts/fetch_fixtures.py` downloads missing ones into gitignored
`tools/fixtures/`, verifies sha256/size, and reports `--offline`/`--verify-only` absences as
skipped rather than errors. Shared zip edge cases (duplicates first-wins, backslash names,
unsafe paths reported never extracted, `module-info`, multi-release precedence newest
<= runtime major, encrypted members classified not crashed, zip64 via `zipfile`) live in
`xtraxlib/zip.py` and are wired into scan/unpack/class iteration (§5, `test_zip.py`).

**Dashboard (`progress_server.py`).** `python xtrax\progress_server.py --port 8765 --host
127.0.0.1 --open`. Serves `progress.html` at `/` and recomputed JSON at `/api/status`
(polled every 1.5 s). No state of its own: it reads the real cache/run artifacts under
`work/` and runs selftest probes (pytest, CLI contract probes, MCP probe, updater selftest,
Rust parity probe, patch probe + JVM oracle) to derive gate grades (tests, driver_core,
fingerprint_engine, fingerprint_rules, corpus, normalize, decompile_cascade, merge, verify,
cache, run, unpack_deobf, patch, mcp, autoupdate, rust_exe). Overall grade is the weakest gate.

---

## 5. Tests

`xtrax/tests/` — 26 files plus `conftest.py`, **359 pytest items** collected and **359 passed**
on 2026-12-22 (`python -X utf8 -m pytest xtrax\tests -o addopts="" --collect-only -q` with the
Python 3.11 exe in §8 -> `359 tests collected`; counts below are collected items, parametrized
cases expanded, from that same collect-only run; full-suite result `359 passed`).

| File | Items | Covers |
|---|---:|---|
| `test_cache.py` | 4 | cache key/mismatch/wipe semantics |
| `test_classfile_fuzz.py` | 40 | adversarial/truncated class parser inputs (only ClassFormatError allowed) |
| `test_cli.py` | 8 | CLI JSON contract and flags |
| `test_decompile.py` | 4 | engine command construction / cascade helpers |
| `test_decompile_capabilities.py` | 9 | `ENGINE_CAPABILITIES` routing, skipped engines, fallback |
| `test_decompile_failures.py` | 12 | failure classification (`classify_failure`, caps) |
| `test_decompile_guard.py` | 13 | pre-flight limits env vars + limited cascade report |
| `test_fingerprint.py` | 8 | fingerprint verdicts + rules on corpus jars |
| `test_fixtures_fetch.py` | 6 | fixture-download lock, offline/verify-only, hash checks |
| `test_jar_fuzz.py` | 11 | no-crash contract over seeded mutated jars (scan/unpack/patch/decompile) |
| `test_matrix.py` | 33 | matrix manifest/expectation/report harness |
| `test_mcp.py` | 6 | MCP stdio initialize/list/call/job flow |
| `test_normalize.py` | 8 | name map rules and tree rewrite |
| `test_patch.py` | 110 | patch rules, artifacts, odd inputs, `validate_replacement_code`, honest `ok`/`status` |
| `test_rust_scan.py` | 7 | Rust scan parity with Python oracle (whole module **skipped if binary not built**) |
| `test_decrypt.py` | 6 | decryptor harvest/interpreter/harness + ZKM shapes |
| `test_deflatten.py` | 3 | dispatcher-chain linearization, stackmap refusal, CLI roundtrip run-output equality |
| `test_dump.py` | 4 | synthetic dump agent + preflight ack gate |
| `test_rewrite.py` | 4 | proven-constant call-site rewriting |
| `test_rewrite_audit.py` | 7 | rewrite audit repros |
| `test_sandbox.py` | 4 | sandbox timeout/env/cap harness |
| `test_transforms.py` | 20 | transform detectors (incl. ZKM string-param/cached-getter pins), budgets/`truncated`, generic fallback calibration |
| `test_unpack.py` | 8 | loader/packer detection and extraction |
| `test_updater.py` | 7 | Ed25519 manifest, staging, rollback |
| `test_verify.py` | 5 | diagnostic classification and summary |
| `test_zip.py` | 12 | zip edge cases: zip64, dupes, backslashes, unsafe, module-info, MR precedence, encrypted |

`test_decrypt.py`, `test_rewrite.py`, `test_deflatten.py`, `test_dump.py`, `test_sandbox.py`, and `test_rewrite_audit.py` cover the decrypt/rewrite/deflatten/dump stages (§3).

---

## 6. Coverage limits (honest matrix)

| Input class | Status | Why / what is missing |
|---|---|---|
| Plain jars | Works | Corpus `corpus/plain/sample.jar` (7 classes) runs scan -> cascade -> normalize -> verify end to end. |
| 3 known families: plain, Branchlock, Skidfuscator | Fingerprint works on corpus | `sample-bl.jar` -> branchlock 0.88 + `synthetic-classes`; `sample-skid.jar` -> skidfuscator 0.86; `sample.jar` -> unmarked 0.2 (expected). 15 marker rules exist but only these 3 families have corpus jars; see `work/corpus_benchmark.json`. |
| Unknown / renamed obfuscators | Heuristic + transforms | No rule fire -> `encrypted-loader` 0.55 / `custom-loader` 0.45 first, then `generic-obfuscated` when the transforms score >= 0.45 (confidence `min(0.8, 0.3+0.5*score)`), then `renamed` 0.35, else `unmarked` 0.2. Transforms sampling is bounded (5000 classes / 64 MiB code) and discloses truncation; a truncated inventory can miss detectors past the bound. |
| Packed / encrypted classes | Detected; strings/decryptors recovered where provable | `unpack` flags encrypted entries, nested archives, opaque/high-entropy resources and can extract them; `decrypt`+`rewrite` recover proven-constant string decryptors in place; `dump` can collect loaded class bytes from a sandboxed run. Full packed-jar unpacking (custom loaders, VM-protected bytecode) is still not wired. |
| Signed jars | Detected, not re-signed | `patch` lists `META-INF` signature entries and sets `signature_invalidated` (with a stderr warning) when it changes bytes, but never updates digests or re-signs — the patched jar's signature no longer verifies. It still runs normal class loading. |
| Kotlin / Scala | Partial | Engines emit Java; `verify` compiles `*.java` with `javac` only; `normalize` rules are Java-identifier specific; Kotlin/Scala metadata is not handled. |
| JDK 22+ class files | Unproven | `verify.javac_for` picks the smallest installed JDK with `version >= major - 44` (falls back to any installed JDK). Class versions newer than the newest installed JDK have not been tested. |
| Android (dex/apk/aar) | Unsupported | Only zip/jar archives are read; no dex parser, engines are JVM bytecode only. |
| Huge jars | Guarded, then timeout-bound | Pre-flight limits (§3: `XTRAX_MAX_CLASSES` 5000 / jar 200 MB / uncompressed 1 GB / entries 200000, all env-overridable) return `limited: true` with no engine launch when tripped. Under the limits, all engines run in parallel each with `-Xmx2g`; timeouts 900/900/300/900 s, verify 1800 s. A stage that exceeds timeout returns `timed_out: true`. |

Additional current gaps, explicitly: `patch` cannot emit branchy replacement bodies without
`keep_code_attributes` (no StackMapTable synthesis — see `validate_replacement_code`);
`deflatten` linearizes only acyclic dispatcher chains (no StackMapTable, no interior targets,
no cyclic state graphs); loop-shaped flattening still needs full CFG reconstruction (§3);
`xtrax.html` is a mockup, not a description of current code. `work/improve-queue.md` tracks
the queue (items 1-22 done at last tick; see that file for current state).

---

## 7. Corpus and evidence

`corpus/src/sample/` — 5 source files of the synthetic license-check client (`Main`,
`License`, `Tier`, `Registry`, `Hash`).
- `corpus/plain/sample.jar` — 9,087 bytes, 7 classes, Java 8.
- `corpus/branchlock/sample-bl.jar` — 14,583 bytes, Branchlock 4.1.7 (`configs/branchlock.json`).
- `corpus/skidfuscator/sample-skid.jar` — 43,486 bytes, Skidfuscator 2.0.11.
- `corpus/configs/patch-plain.json` — patch rules mapping `sample.License.verify()`
  (body length 37 -> replacement `04ac`, i.e. `iconst_1`/`ireturn`).
Evidence payloads in `docs/` (`novaclient-*.json`, `sample-plain-run.json`,
`jarforge-manifest.json`, `mockup.png`) and `work/corpus_benchmark.json`.

Matrix corpus (`corpus/matrix/`, §4): `manifest.json` (the 3 jars above, pinned sha256),
`generated/` (11 jars from `scripts/make_fixtures.py`; jars gitignored), `download.json`
(8 pinned real-world fixtures fetched to `tools/fixtures/` by `scripts/fetch_fixtures.py`),
`PLANNED.md`. Reports land in `work/matrix/report.json` (3/3) and the generated-manifest
report (11/11), both generated 2026-12-22.

---

## 8. Environment and gotchas

- Python 3.11 at `C:\Users\Daniel\AppData\Local\Programs\Python\Python311\python.exe`; stdlib
  only at runtime. Name that exe explicitly for pytest: bare `python` on this box resolved to
  a venv without pytest during the 2026-12-22 doc pass. `pyproject.toml` declares ruff config
  (`E/F/I/UP/B`, line-length 100, py311; `UP045` ignored, per-file ignores for files owned by
  parallel builders).
- Runtime env knobs: decompile pre-flight `XTRAX_MAX_CLASSES` / `XTRAX_MAX_JAR_BYTES` /
  `XTRAX_MAX_UNCOMPRESSED_BYTES` / `XTRAX_MAX_ENTRIES` (§3), `XTRAX_RUNTIME_MAJOR` for
  multi-release precedence in `zip.py` (default 65), `XTRAX_NO_UPDATE` for the updater, and
  `XTRAX_UI_NO_BROWSER=1` to stop the Rust `ui` command opening a browser.
- Engines are looked up in `vendor/jars/`: `vineflower-1.12.0.jar`, `cfr-0.152.jar`,
  `procyon-decompiler.jar`, `jadx-1.5.7-all.jar`. Other registered-but-unwired tools:
  `krak2`, `breversed`, `javadeobf`, `threadtear`, `jbse`, `asm`, `byteman`, `jacoco`, `z3`.
- `--out` / `--verbose` go before the subcommand.
- `xtrax/target/`, `tools/`, `vendor/`, `work/` are gitignored; never commit them.
- Cache entries include tool sizes/mtimes plus `DiagCompile.class` size/mtime, so rebuilding
  the helper or changing an engine jar invalidates affected slots.
- Unpack/analyze never executes jar content; extraction is bounded and written only under
  the run directory.
