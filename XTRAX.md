# XTRAX — working reference

`xtrax` is a CLI toolkit for Java `.jar` files: it fingerprints the obfuscator, inspects
archive layout and loaders, decompiles with a 4-engine JVM cascade, rewrites illegal JVM
names into legal Java identifiers, verifies the result with `javac`, and applies declarative
bytecode patch rules. Every command prints one JSON object on stdout; every stage is
individually addressable and content-hash cached.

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
    fingerprint.py         stage 1: archive + bytecode fingerprint
    unpack.py              stage: loader/packer/archive-layout inspection
    patch.py               stage: declarative bytecode patch engine
    decompile.py           stage: parallel engine cascade + per-class merge
    normalize.py           stage: illegal JVM name -> legal Java identifier rewrite
    verify.py              stage: javac verify via DiagCompile + diagnostic classifier
    updater.py             signed update manifest verify / stage / rollback (Ed25519)
    mcp.py                 MCP stdio server + background job registry
    progress.py            activity log helper used by the stages
  rules/fingerprint.json   15 marker rules, rules version 1
  java/DiagCompile.java    batch javac helper (javax.tools), compiled .class next to it
  src/*.rs                 Rust driver: main.rs, fingerprint.rs, classfile.rs, zip.rs, sha256.rs
  Cargo.toml               crate xtrax 0.2.0; deps flate2 1.1, serde_json 1.0
  tests/                   12 pytest files + conftest.py
  progress_server.py       live dashboard server (serves progress.html + /api/status)
  progress.html            dashboard UI
  xtrax.html               old design mockup only; not wired to anything
xtrax.cmd                  repo-root Windows shim -> runs xtrax\xtrax.py with Python 3.11
corpus/                    synthetic license-check client: src, plain/branchlock/skidfuscator jars,
                           configs (branchlock.json, patch-plain.json)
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
| `run <jar>` | `--engine ...`, `--no-scan`, `--no-cache` | Currently scan + decompile only, returned as one summary object. (It does not call unpack/patch/verify directly even though `STAGE_NAMES` lists `scan, unpack, patch, decompile, normalize, verify, run`.) |

**JSON contract:** exactly one JSON object on stdout per command. Exit `0` means the stage
returned a payload; exit `1` means it could not run, and stdout carries
`{"stage": "<command>", "error": "<message>"}` (no traceback on stdout). Cached payloads
carry `"cached": true`.

**Cache layout:** `work/cache/<first 2 hex>/<sha256>/<stage>/`, with `meta.json` holding
the key (jar sha + stage name + stage params + size/mtime identity of every tool). A key
mismatch wipes that stage directory before rerunning. Stage dirs: `fingerprint`, `unpack`,
`patch`, `decompile-<engine>`, `normalize-<engine>`.
Per-jar artifacts live under `work/runs/<sha256[:16]>/`: `fingerprint.json`, `unpack.json`,
`patch.json`, `normalize-<engine>.json`, `decompile.json`, `chosen.json`, `src/` (merged
tree), `verify.json`.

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

---

## 3. Pipeline stages — what each really does

**scan / fingerprint (`fingerprint.py`).** Reads the zip directory and parses every class
constant pool (no class executed, no network). Emits archive counts, class-version
histogram/`newest_major`/`newest_jdk`, name-shape metrics, class-structure metrics
(synthetic classes/methods, `source_file_ratio`, `clinit_ratio`, throwable supers, long and
encrypted strings), tags (`encrypted-class-entries`, `nested-archive`, `custom-classloader`,
`loader-named`, `native-methods`, `numeric-rename`, `short-name-rename`,
`root-package-dump`, synthetic-class/method, string tags), marker evidence against
`rules/fingerprint.json`, and a verdict `{family, label, confidence, markers}`. Fallback
families when no rule fires: `encrypted-loader` 0.55, `custom-loader` 0.45, `renamed` 0.35,
`unmarked` 0.2. 15 marker rules exist (zkm, qprotect, allatori, stringfog, branchlock,
skidfuscator, bozar, scuti, jnic, radon, dasho, superblaubeere27, alpheratzteam,
paramorphism, proguard); only plain, Branchlock and Skidfuscator have corpus jars.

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
  code. No StackMapTable is generated, so branchy replacements fail `-Xverify:all`.
- `string_constant` — repoints matching `CONSTANT_String` entries at a fresh `CONSTANT_Utf8`
  holding `to` (max 65535 modified-UTF-8 bytes); other users of the old Utf8 are untouched.
  Fields: `from`, `to`, optional `class`, optional `entry`, optional `limit`.

Result carries `applied[]` (rule, class, original code hex/limits or original string+CP
indices, patched values), `skipped[]`, `errors[]`, `applied_count`, `skipped_count`,
`error_count`, `changed_classes`, `changed_entries`, `patched_jar`, `patched_sha256`, `ok`.
`ok` currently means "no rule errors" — a run where zero rules matched (`skipped` only) can
still be `ok: true`. The engine is not signature-aware: patching a signed jar leaves
`META-INF/*.SF/*.RSA` stale and invalidates the signature.

**decompile (`decompile.py`).** Engines run in parallel (one JVM per engine, `-Xmx2g`), each
over the whole jar into `decompile-<engine>/src`: Vineflower 1.12.0, CFR 0.152, Procyon 0.6.0,
jadx 1.5.7 (`jadx.cli.JadxCLI --no-res`). Timeouts: vineflower/cfr/jadx 900 s, procyon 300 s.
Procyon has no class-count cut-off in the current code. Each engine's tree is normalized,
then verified; the engine record stores rc/timed_out, file counts, normalize summary, verify
summary and `source_error_files`. Merge walks jar classes in sorted order and picks the first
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
`xtrax/target/release/xtrax.exe` is 329,728 bytes. Implements only `xtrax info` and
`xtrax scan <jar>` — SHA-256, zip reading, classfile parse and fingerprint; it reads
`rules/fingerprint.json` from cwd/relative paths. No decompile, unpack, patch or MCP in Rust.

**Dashboard (`progress_server.py`).** `python xtrax\progress_server.py --port 8765 --host
127.0.0.1 --open`. Serves `progress.html` at `/` and recomputed JSON at `/api/status`
(polled every 1.5 s). No state of its own: it reads the real cache/run artifacts under
`work/` and runs selftest probes (pytest, CLI contract probes, MCP probe, updater selftest,
Rust parity probe, patch probe + JVM oracle) to derive gate grades (tests, driver_core,
fingerprint_engine, fingerprint_rules, corpus, normalize, decompile_cascade, merge, verify,
cache, run, unpack_deobf, patch, mcp, autoupdate, rust_exe). Overall grade is the weakest gate.

---

## 5. Tests

`xtrax/tests/` — 12 files plus `conftest.py`:

| File | Covers |
|---|---|
| `test_cache.py` | cache key/mismatch/wipe semantics |
| `test_classfile_fuzz.py` | adversarial/truncated class parser inputs (only ClassFormatError allowed) |
| `test_cli.py` | CLI JSON contract and flags |
| `test_decompile.py` | engine command construction / cascade helpers |
| `test_fingerprint.py` | fingerprint verdicts + rules on corpus jars |
| `test_mcp.py` | MCP stdio initialize/list/call/job flow |
| `test_normalize.py` | name map rules and tree rewrite |
| `test_patch.py` | patch rules, artifacts, odd inputs |
| `test_rust_scan.py` | Rust scan parity with Python oracle (skipped if binary not built) |
| `test_unpack.py` | loader/packer detection and extraction |
| `test_updater.py` | Ed25519 manifest, staging, rollback |
| `test_verify.py` | diagnostic classification and summary |

Last run on 2026-12-22: `python -m pytest xtrax/tests -q` -> **145 passed in 38.48s**
(count rose from 114 to 145 during the same day as parallel builders added tests; re-run to
get the current number).

---

## 6. Coverage limits (honest matrix)

| Input class | Status | Why / what is missing |
|---|---|---|
| Plain jars | Works | Corpus `corpus/plain/sample.jar` (7 classes) runs scan -> cascade -> normalize -> verify end to end. |
| 3 known families: plain, Branchlock, Skidfuscator | Fingerprint works on corpus | `sample-bl.jar` -> branchlock 0.88 + `synthetic-classes`; `sample-skid.jar` -> skidfuscator 0.86; `sample.jar` -> unmarked 0.2 (expected). 15 marker rules exist but only these 3 families have corpus jars; see `work/corpus_benchmark.json`. |
| Unknown / renamed obfuscators | Heuristic only | No rule fire -> `unmarked` 0.2, or heuristic `renamed` 0.35 / `custom-loader` 0.45 / `encrypted-loader` 0.55. No structural decryptor-shape detector. |
| Packed / encrypted classes | Detected, not recovered | `unpack` flags encrypted entries, nested archives, opaque/high-entropy resources and can extract them; nothing is decrypted, no deobfuscation passes are wired (BReversed/JavaDeobfuscator/Threadtear/JBSE are only in the tool registry). |
| Signed jars | Not signature-aware | No code reads `META-INF/*.SF/*.RSA`; `patch` rewrites classes without updating digests and therefore invalidates the signature. The patched jar still runs normal class loading. |
| Kotlin / Scala | Partial | Engines emit Java; `verify` compiles `*.java` with `javac` only; `normalize` rules are Java-identifier specific; Kotlin/Scala metadata is not handled. |
| JDK 22+ class files | Unproven | `verify.javac_for` picks the smallest installed JDK with `version >= major - 44` (falls back to any installed JDK). Class versions newer than the newest installed JDK have not been tested. |
| Android (dex/apk/aar) | Unsupported | Only zip/jar archives are read; no dex parser, engines are JVM bytecode only. |
| Huge jars | Slow / timeout-bound | All engines run in parallel each with `-Xmx2g`; timeouts 900/900/300/900 s, verify 1800 s. A stage that exceeds timeout returns `timed_out: true`. No pre-flight size/class-count guard exists yet (queue item 10). |

Additional current gaps, explicitly: `run` executes scan + decompile only (not unpack/patch/
verify); `patch` `ok` does not distinguish "all rules skipped" from "all applied"; there is
no StackMapTable synthesis; `xtrax.html` is a mockup, not a description of current code.
`work/improve-queue.md` tracks the open items.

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

---

## 8. Environment and gotchas

- Python 3.11 at `C:\Users\Daniel\AppData\Local\Programs\Python\Python311\python.exe`; stdlib
  only at runtime. `pyproject.toml` declares ruff config (`E/F/I/UP/B`, line-length 100,
  py311; `UP045` ignored, per-file ignores for files owned by parallel builders).
- Engines are looked up in `vendor/jars/`: `vineflower-1.12.0.jar`, `cfr-0.152.jar`,
  `procyon-decompiler.jar`, `jadx-1.5.7-all.jar`. Other registered-but-unwired tools:
  `krak2`, `breversed`, `javadeobf`, `threadtear`, `jbse`, `asm`, `byteman`, `jacoco`, `z3`.
- `--out` / `--verbose` go before the subcommand.
- `xtrax/target/`, `tools/`, `vendor/`, `work/` are gitignored; never commit them.
- Cache entries include tool sizes/mtimes plus `DiagCompile.class` size/mtime, so rebuilding
  the helper or changing an engine jar invalidates affected slots.
- Unpack/analyze never executes jar content; extraction is bounded and written only under
  the run directory.
