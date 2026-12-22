# XTRAX — Handoff Brief for the Next AI

Paste-ready brief. Read this file first, then work in the main folder below.
You may (and should, for large jobs) spawn subagents — see §9 for how.

---

## 0. TL;DR

- **Product name: `xtrax`** (renamed from `mt` by the owner; code still says `mt` / driver 0.1.6 — rename is a task, not done yet).
- **What it is:** an AI-facing multitool that fingerprints obfuscated Minecraft client `.jar`
  files, decompiles them with a 4-engine JVM cascade, verifies the recovered Java compiles,
  merges the best per-class output, and (planned) patches license-check bytecode.
- **Main working folder:** `C:\Users\Daniel\Downloads\jarforge` ← develop here.
- **Snapshot/handoff folder:** `C:\Users\Daniel\Downloads\jarforge-mt` — older self-contained
  copy + evidence. Do not develop in it.
- **Existing long brief:** `C:\Users\Daniel\Downloads\jarforge-mt\README.md` — read it for
  measured numbers, JSON contracts, corpus, patch target bytecode. This file (`XTRAX.md`)
  is the short authoritative brief: direction, grading, repo, subagents, next jobs.
- **Repo:** yes — **private GitHub repo named `xtrax`** (§8). Not created yet.

---

## 1. Goal / what we're trying to accomplish

Build `xtrax`, eventually a single-file Rust `xtrax.exe` (plus bundled JVM payload), that:

1. **`scan` / fingerprint** — identify the obfuscator protecting a jar (ZKM/Zelix, qProtect,
   Branchlock, Skidfuscator, custom loaders, renamed) from archive + class-file structure.
2. **`normalize`** (next job) — rewrite illegal JVM identifiers (`package 911.911.911;`,
   `class 911$0157`) into legal Java identifiers so decompiled source can actually be compiled.
3. **`decompile`** — run Vineflower / CFR / Procyon / jadx in parallel per jar, verify each
   engine's output with `javac`, merge per class (first clean engine in cascade order wins).
4. **`verify`** — batch-compile a source tree against the jar via the `DiagCompile` helper,
   classify diagnostics as source-error vs dependency-error vs name-invalid.
5. **`patch`** (later) — neutralise a license check by rewriting one method's bytecode
   (rule-based, gated, original bytes recorded; corpus target already mapped in the long README §5).
6. Later still: unpack/deobf stage for packed/loader jars, an MCP server (`xtrax mcp`) so
   subagents can drive stages, and autoupdate (small launcher + versioned payloads).

**Design rules (do not break):**
- CLI-first, **one JSON object on stdout** per command. No `--json` flag (mockup only).
- Every stage addressable on its own: `scan`, `decompile`, `verify`, `run` (+ future `normalize`, `patch`).
- `--out` / `--verbose` are **global** options — they must come **before** the subcommand.
- Deterministic, hash-keyed cache under `work/cache/<aa>/<sha256>/<stage>/`; warm rerun = 0 s.
- Rust core eventually; JVM only for the decompiler engines and `javac`. Python driver now.
- Grade the **tools' work only** (fingerprint/coverage/source-health/operations). Do **not**
  grade whether a rebuilt jar behaves identically at runtime — owner explicitly cut that gate.

---

## 2. Folders — which is which

| Folder | Role |
|---|---|
| `C:\Users\Daniel\Downloads\jarforge` | **MAIN working tree.** All code + full toolset + real cache. Develop here. |
| `C:\Users\Daniel\Downloads\jarforge-mt` | Clean snapshot made for handoff: driver copy, corpus, 4 engine jars, `docs\` evidence JSONs, long `README.md` (29 KB). Runs standalone. **Do not edit.** |
| `C:\Users\Daniel\Downloads\jarforge\tools\` (~1.44 GB) | JDK 8/17, Gradle 9.9.4, Maven 3.9.9, Byteman, JaCoCo, Z3, Arthas zips. |
| `C:\Users\Daniel\Downloads\jarforge\vendor\jars\` | All tool jars (engines + BReversed deps, ASM, Skidfuscator, Threadtear, JBSE, SootUp, Byte Buddy…). |
| `C:\Users\Daniel\Downloads\jarforge\vendor\src\` (~864 MB) | Unpacked upstream sources (incl. Branchlock releases, Deobfuscator test jars). |
| `C:\Users\Daniel\Downloads\jarforge\work\` (~227 MB) | `cache\` (hash-keyed stage cache) + `runs\` (per-jar outputs). Regenerable, never commit. |
| `C:\Users\Daniel\Downloads\jarforge\mt\` | **The driver source.** Python 3.11, stdlib only, driver 0.1.6. |
| `C:\Users\Daniel\Downloads\jarforge\corpus\` | Synthetic license-check test client + obfuscated variants (see §5). |

`jarforge-mt` does **not** have the full toolset — only the 4 engine jars
(Vineflower, CFR, Procyon, jadx) + `DiagCompile.class`, relying on installed JDK 21.
Anything past today's stages needs `jarforge`'s `tools\`/`vendor\`.

---

## 3. Current code (`jarforge\mt\`, driver 0.1.6)

```
mt\mt.py                  entry point (python mt.py <cmd>)  —  wrapper: mt.cmd at jarforge root
mt\mtlib\cli.py           argparse front end, JSON emission, cmd_info/scan/decompile/verify/run
mt\mtlib\paths.py         layout, Tool registry, TOOLSET_VERSION="1", DRIVER_VERSION="0.1.6"
mt\mtlib\cache.py         hash-keyed stage cache (meta.json key, slot wipe on mismatch)
mt\mtlib\util.py          subprocess runner, sha256, JSON IO
mt\mtlib\classfile.py     class-file constant-pool/attribute parser (445 lines)
mt\mtlib\fingerprint.py   stage 1: archive + bytecode fingerprint vs rules/fingerprint.json
mt\mtlib\decompile.py     stage 3: parallel engine cascade + per-class merge (344 lines)
mt\mtlib\verify.py        javac verify via DiagCompile + diagnostic classifier (483 lines)
mt\rules\fingerprint.json marker rules (zkm 95, qprotect, branchlock 70, …), rules.version = 1
mt\java\DiagCompile.java/.class  batch javac helper (javax.tools), compiled --release 8
mt\mt.html                UI mockup ONLY (v0.2.0 / 4.1 MB / --json / normalize+patch rows are aspirational)
```

Tool registry keys (`paths.resolve_tools`): `java`, `javac`, `vineflower`, `cfr`, `procyon`,
`jadx`, `krak2`, `breversed`, `javadeobf`, `threadtear`, `jbse`, `asm` (jar-dir), `byteman`,
`jacoco`, `z3`. Only the 4 engines + java/javac are wired into commands today.

**Commands:**
```
mt.cmd info
mt.cmd scan <jar> [--no-cache]
mt.cmd decompile <jar> [--engine auto|vineflower|cfr|procyon|jadx] [--no-scan] [--no-cache]
mt.cmd verify <jar> [--dir <src-dir>] [--no-scan] [--no-cache]
mt.cmd run <jar> [--engine ...] [--no-scan] [--no-cache]
python mt\mt.py --out work\sample-run.json run corpus\plain\sample.jar   (reference smoke run, 38.75 s)
```
Exit 0 = stage returned JSON; 1 = could not run (uncaught → `{"stage","error"}` JSON, still no traceback on stdout).

**Engines** (`decompile.py`): cascade order vineflower → cfr → procyon → jadx,
`ThreadPoolExecutor` parallel, one JVM each, `-Xmx2g`, timeouts 900/900/300/900 s.
Machines: 4 cores / 16 GB RAM — engine JVM quota matters when adding subagent/MCP concurrency.

---

## 4. Measured state (real numbers — details in `jarforge-mt\README.md` §4)

| Target | Fingerprint | Coverage | Source health | Ops | Overall |
|---|---|---|---|---|---|
| NovaClient `6e142fad…` (ZKM, 882 cls, 110.4 MB) | **A** `zkm` 0.95, 5.313 s | **B** 876/882 = 99.32% | **F** (normalize missing; jadx alone 814/820 = 99.27% → B) | **F** (parallel wall on big jar unmeasured; Procyon rc `4294967295` mislabelled) | **F** |
| `corpus\plain\sample.jar` (7 cls) | N/A (unmarked 0.2, expected) | **A** 5/5 | **A** merged 5/5 clean | **C** 38.75 s measured | **C** |
| `corpus\branchlock\sample-bl.jar` | **F** `unmarked` 0.2 — rule never fires | not run | not run | not run | **F** |

Key finding: ZKM emits `package 911.911.911;` / `class 911$0157` — legal JVM, illegal Java.
880/882 Vineflower+CFr files are name-invalid before `javac`; only jadx (rewrites names
itself) is judgeable today. Hence normalize is job #1.

Section grades (manual, owner rubric — fingerprint / coverage / source-health / operations,
overall = weakest gate): driver core **B**, fingerprint engine **A**, fingerprint rules **D**,
normalize **F**, decompile cascade **C**, merge **B**, verify **B**, cache **B**, `run` **B**,
unpack/deobf **F**, patch **F**, corpus **C**, snapshot-as-everything **D**, UI mockup **D**,
Rust exe **F**, MCP **F**, autoupdate **F**, tests/grading command **F**. **Project overall: F**
— the missing stages rule; the working core (scan + cascade + verify on clean jars) is sound.

---

## 5. Corpus (`jarforge\corpus\`)

Synthetic license-check client, 5 sources in `corpus\src\sample\`:
`Main`, `License` (`verify()`: expected = first 8 bytes hex of `SHA-256("bench-salt-2026:"+user)`,
valid key for `guest` = `053ca87e2c19933a`), `Tier`, `Registry` (lambda/try-finally — the file
Vineflower miscompiles; CFR rescues it in merge), `Hash`.

- `corpus\plain\sample.jar` — compiled `--release 8 -g`, 9,087 bytes, 7 classes. **A-grade smoke target.**
- `corpus\branchlock\sample-bl.jar` — Branchlock 4.1.7 obfuscated (14,583 bytes), config in
  `corpus\configs\branchlock.json`. Runs identically; fingerprint misses it completely.
- `corpus\skidfuscator\` — **empty.** Skidfuscator corpus run not done yet (jar is on disk:
  `vendor\jars\skidfuscator-2.0.11.jar`).

Patch target (already mapped, long README §5.2): replace `sample.License.verify()` body
(bytes 0–36) with `iconst_1`/`ireturn`, Code attr 4 bytes, `max_stack 1`, `max_locals 1`.

---

## 6. Toolchain on disk (all in `jarforge`, nothing to download for the next stretch)

Engines wired: Vineflower 1.12.0, CFR 0.152, Procyon 0.6.0, jadx 1.5.7.
Staged, not wired: Krakatau `krak2.exe`, BReversed (`app.jar` 75 KB), JavaDeobfuscator
1.0-SNAPSHOT (**no `Main-Class`, `Deobfuscator` has no `main()`** — needs a launcher calling
`me.ANONIMUS.deobf.Deobfuscator.run(String[])`), Threadtear 3.0.1 GUI, JBSE 0.12.0, SootUp 4.0.0,
ASM 9.10.1, Byteman 4.0.27, JaCoCo 0.8.16, Z3 5.5.0, Arthas, Byte Buddy.
JDKs: Temurin 21 (default), Temurin 25, `tools\jdk-17.0.21.1+2`, `tools\jdk8u514-b01`.
Python 3.11 at `C:\Users\Daniel\AppData\Local\Programs\Python\Python311\python.exe`.
rustc/cargo 1.97.1 installed (Rust port not started).

Pinned hashes (SHA-256, measured):
```
1dfcfe97… vineflower-1.12.0.jar        1,633,863
f686e8f3… cfr-0.152.jar                2,162,315
821da960… procyon-decompiler.jar       2,004,704
4dd77270… jadx-1.5.7-all.jar          80,756,197
8d5bc1f6… skidfuscator-2.0.11.jar     14,857,303
272c1ba6… branchlock4-4.1.7-all.jar    4,904,138   (vendor\src\branchlock_obf\…\releases\)
d8d495ed… corpus\plain\sample.jar          9,087
fed775b9… corpus\branchlock\sample-bl.jar 14,583
```

Do **not** add: IDA/Ghidra (bytecode path doesn't need them), more decompilers (4 is enough),
Threadtear GUI until a loader needs its passes.

---

## 7. Next jobs (in order)

1. **`normalize` stage** — new `mt\mtlib\normalize.py`, own cached stage: deterministic map
   (package segment `911` → `pkg_911`; class `911$0157` → `C911$0157`; keyword-safe prefix rule),
   rewrite package/imports/type refs, move files to mapped paths. Wire before `verify`.
   Re-run verify + merge per engine on NovaClient; source-health becomes judgeable.
2. **Per-class fallback cascade** — engine 1 whole jar → only failed classes to engine 2 → …
   (Procyon disabled above 500 classes). Measure parallel wall time on NovaClient.
3. **Structural fingerprint detectors** — Branchlock (and later qProtect/ZKM flow) without
   name/string markers: decryptor method shape, exception helpers, attribute patterns.
4. **Corpus benchmark** — generate Skidfuscator jar from `sample.jar`; `scan`+`run` over
   plain / Branchlock / Skidfuscator with timing JSON per obfuscator.
5. **Rename `mt` → `xtrax`** — binary `xtrax.exe`, `xtrax.cmd` shim, module/package names,
   mockup text. Keep stage JSON field names stable during the rename.
6. **Rust port** — `cargo` project → `mt.exe`/`xtrax.exe` (~1–3 MB driver alone; engines stay
   external JVM jars). Preserve stage names, JSON fields, cache layout, exit codes.
   Full offline bundle = driver + jlink JRE (40–60 MB) + engine jars (82.5 MiB) ≈ 130–150 MB.
7. **Unpack/deobf stage** — loader detection (custom ClassLoader, encrypted entries), pull-based
   class dumping, BReversed/JavaDeobfuscator launcher/Threadtear passes, JBSE+SootUp for opaque predicates.
8. **Patch engine + oracle** — rule format (match class/method/descriptor/pattern → replacement
   bytes, record originals), Byteman/JaCoCo runtime oracle, map real clients' license checks one at a time.

Known code gaps, explicitly: no `normalize`, no `patch`, no per-class engine filtering;
NovaClient `chosen` map is provisional (predates name-invalid partition);
`mt.html` mockup numbers (v0.2.0, 4.1 MB, 1357 s, 6-source/0-dep) are placeholders —
measured values in long README §4 are authoritative.

---

## 8. Private GitHub repo — yes

**Create a private repo named `xtrax`.** Rationale: authored driver/rules/corpus/docs are the
asset; tool binaries and target jars are not. Private = rules, patch targets, and evidence stay
yours, collaborators/subagents can clone, and it becomes the autoupdate release host later.
(gh is installed and authed on this machine as `345trsagfsafas43`; no `xtrax`/`mt` repo exists yet.
GitHub file limit is 100 MB — jadx at 80.7 MB would fit but must not be committed anyway, see below.)

**What goes in the repo (commit):**
`mt\` (driver + rules + `java\DiagCompile.java`), `corpus\src\`, `corpus\configs\`,
`corpus\plain\sample.jar`, `corpus\branchlock\sample-bl.jar` (small, synthetic — fine),
`docs\` evidence JSONs, this brief + long README, `mt.cmd`, `.gitignore`, and a
`scripts\fetch-tools.ps1` (to write) that downloads/pins every tool jar by URL + SHA-256 (§6).

**Never commit:** `tools\`, `vendor\` (all jars/src), `work\` (cache+runs), `__pycache__\`,
target client jars (Corz/NovaClient/grim/…), Branchlock release jars, JDK zips.
Use GitHub Releases (private repo) for engine/JRE bundles if a fat binary ships; fetch script
verifies hashes from the §6 pin table.

**`.gitignore` (write before first `git add`, init in `jarforge\`):**
```
tools/
vendor/
work/
__pycache__/
*.pyc
*.class            (except mt/java/DiagCompile.class if you want it tracked — prefer building it)
```
Then: `git init` in `jarforge`, `gh repo create xtrax --private`, add only the commit set above.
**Never `git add .` blind** in `jarforge` until the ignore file is verified with `git status`.

---

## 9. Subagents + future MCP (how the next AI should work)

**Today (CLI is the interface):** the main agent owns all writes to `work\` cache/artifacts.
Spawn subagents for read-heavy packets and keep them off shared state:

1. Main runs `scan` + `run`, waits for the merged tree.
2. Main partitions classes (by package prefix or class-key ranges; one packet per error file
   from `source_error_files.json`).
3. Each subagent gets: jar sha/path, its class packet, read access to `work\runs\<sha16>\src\`
   slices + per-engine trees (`work\cache\<aa>\<sha>\decompile-<engine>\src\`), and the
   `verify` JSON. It returns structured findings keyed by class key: cleanest engine,
   diagnostics, normalize issue vs real decompiler bug. **Subagents write nothing shared.**
4. Main merges findings, re-runs deterministic stages.

Watch RAM: each engine JVM is `-Xmx2g`; 4 already ≈ 8 GB on this 16 GB box. Cap concurrent
engine processes (≤2) once jobs are shared — never let subagents launch `java` directly.

**Planned `xtrax mcp`** (stdlib JSON-RPC over stdio in Python now, or in the Rust binary later):
tools `mt_scan`, `mt_run`, `mt_job` (job_id + wait/poll + progress — decompile takes minutes,
never block an MCP call), `mt_classes` (paginated, glob), `mt_source` (slice), `mt_grep`,
`mt_engine_errors`, `mt_verify`, `mt_artifacts`. Rules: return summaries + handles, never the
whole 876-file tree or 110 MB scan JSON; slot lock files so two subagents asking for the same
sha+stage coalesce on one engine run. Needs job registry + per-class stage filters first (§7.2).

**Autoupdate (later, design settled):** tiny stable launcher `xtrax.exe` (~0.5 MB) resolves a
`current` version file → `versions\<ver>\xtrax.exe` + payload (JRE + engine jars). Signed manifest
(Ed25519, key in launcher) at a fixed HTTPS URL = private GitHub repo Releases; components update
separately (driver often, engines/JRE rarely), sha256-verified, staged before swap, previous
version kept for `--rollback`, `XTRAX_NO_UPDATE=1` / `--no-update` to skip. No admin (per-user
`%LOCALAPPDATA%\Programs\xtrax\`). Code-signing cert optional (kills SmartScreen prompts).

---

## 10. Environment + gotchas

- Python: `C:\Users\Daniel\AppData\Local\Programs\Python\Python311\python.exe` (3.11). JDK 21 default `javac`.
- `--out`/`--verbose` before subcommand. NovaClient cache: `work\cache\6e\6e142fad…\decompile-<engine>\result.json`.
- Branchlock jar has no `Main-Class` — run via `-cp` runner. JavaDeobfuscator needs the launcher in §6.
- Unpack unknown jars / run downloaded tool chains in a **VM** (tool folders from `Cracking_Tool_s` / `RE ToolKit` include a sample injector/driver loader).
- Blocked upstream (don't chase): `MinecraftDecompiler` 401, `GraxCode/Jawa` 404, `kraftwerk` no releases; IDA Pro absent and unneeded.
- `jarforge-mt\docs\` holds the evidence payloads (`novaclient-*.json`, `sample-plain-run.json`, `jarforge-manifest.json`, `mockup.png`).

## 11. Ready-to-paste starter prompt for the new chat

> Work in `C:\Users\Daniel\Downloads\jarforge`. Read `C:\Users\Daniel\Downloads\XTRAX.md`
> and `C:\Users\Daniel\Downloads\jarforge-mt\README.md` first. Next job: implement the
> `normalize` stage (`mt\mtlib\normalize.py`, cached, rewrites illegal JVM identifiers to
> legal Java names), wire it before `verify`, then re-run verify + merge per engine on
> NovaClient and the corpus. Use subagents for the per-engine evidence packets (§9);
> only you write to `work\`. Keep the JSON-per-stage contract and existing code style.
> Do not start the Rust port, patch engine, or MCP server until normalize and the
> per-class fallback are done. Repo: private GitHub `xtrax` per §8 — set up `.gitignore`
> and the commit set, never commit `tools\`/`vendor\`/`work\`.
