# Planned matrix fixtures (not active)

The active manifest is `manifest.json`. Fixtures listed here do not exist yet
and are deliberately kept out of the manifest so a run never reports them as
missing. They are covered by queue items 12, 13 and 22.

| Fixture class | What it proves | Planned source |
|---|---|---|
| Java 8 / 11 / 17 / 21 classes | decode + decompile across class-file majors | item 12 `scripts/make_fixtures.py` with `javac --release` |
| `module-info.class` jar | module descriptors parse and round-trip | item 12 |
| Multi-release jar (`META-INF/versions/...`) | versioned entries are counted and selected | item 12 |
| Signed jar (`META-INF/*.SF`, `*.RSA`) | signature awareness / invalidation is reported | item 12 + item 7 |
| Malformed class entry | parser rejects with a structured error, no traceback | item 12 + item 17 |
| Nested jar / embedded archive | unpack reports embedded archives without extraction | item 12 |
| Zip edge cases (duplicate names, zero-byte entries, stored/deflated mix, odd timestamps) | scan/unpack do not crash | item 12 + item 15 |
| Real-world obfuscated jars (ProGuard/R8, Allatori, Stringer, Zelix, DashO, custom/AI-generated) | family-independent transforms + coverage percentages | item 22 |
| Packed / encrypted jars requiring runtime keys | runtime class-dump stage recovers defineClass bytes | items 19-21 |

Each fixture lands in `manifest.json` only after its factual expectations have
been captured from a real run on this repository.

## Wild corpus (item 22)

Groundwork landed alongside this note: `manifest-extended.json` pins ten real
jars already on disk under the Downloads root (paths are repo-relative
`../<name>.jar`, following the same v1 schema as `manifest.json`). Every
expectation in it was captured from a real `fingerprint.scan` run in-session
(scan stage only, six checks per fixture: stage, `verdict.family`,
`verdict.confidence`, `archive.classes` minimum, `transforms.verdict.family`,
`class_version.newest_major`). Nothing in the extended manifest duplicates
the pinned set in `download.json` (guava, kotlin-stdlib, asm, fabric-loader,
neoforge, kotlin-compiler-embeddable, branchlock, skidfuscator).

Scan outcomes observed on disk, for the record:

| Fixture | Size | SHA-256 (prefix) | Classes | Scan verdict |
|---|---|---|---|---|
| `NovaClient-CrackedByDexter.jar` | 115728138 | `6e142fade57e` | 882 | `zkm` 0.95 |
| `cerium.jar` | 16121043 | `986c318f5c60` | 8 | `qprotect` 0.95 |
| `cerium-payload.jar` | 14734511 | `0e89627daf4d` | 567 | `qprotect` 0.95 |
| `Kuzi-Cracked.jar` | 12675881 | `c63f50052cb9` | 723 | `custom-loader` 0.45 |
| `tuff client v1.5.jar` | 697419 | `619dfd1e585b` | 21 | `generic-obfuscated` 0.55 |
| `kryptonclient-1.21.11.jar` | 6128887 | `8d8f43bab296` | 499 | `generic-obfuscated` 0.80 |
| `vape-client-1.21.1.jar` | 39595 | `8dd778eb1ea5` | 9 | `unmarked` 0.20 |
| `donut-client-2.0.jar` | 704362 | `72500ff10a0a` | 91 | `unmarked` 0.20 |
| `x-client-1.4.0.jar` | 69559 | `b8a7f9d16f55` | 36 | `unmarked` 0.20 |
| `feint-client-1.21.11.jar` | 12338361 | `c101bc4d9c56` | 1177 | `unmarked` 0.20 |

### Families still missing

No on-disk jar has yet been confirmed for the following families. Each one
needs a real jar, hashed and scanned in-session, before anything is pinned:

| Family | Where it would come from |
|---|---|
| ProGuard / R8 output | A public sample repo or an Android APK/jar built with a stock ProGuard or R8 config; no generator config exists under `corpus/configs/` today (only `branchlock.json` and `patch-plain.json` are there). |
| Allatori | A public sample repo shipping an Allatori-processed jar, or a lawfully obtained demo output. |
| Stringer | A public sample repo shipping a Stringer-processed jar, or a lawfully obtained demo output. |
| Zelix KlassMaster (zkm) | `NovaClient-CrackedByDexter.jar` already scans as `zkm`; a second, independently sourced zkm sample would confirm the marker is not single-jar luck. |
| DashO | A public sample repo shipping a DashO-processed jar. |
| AI-generated / custom | Hand-written bytecode generators (no committed generator today) or custom rename/flow obfuscators built in-repo; expectations must still come from a real scan. |

### Fetch workflow (`scripts/fetch_wild.py`)

`scripts/fetch_wild.py` is a skeleton fetcher for this corpus, modeled on
`scripts/fetch_fixtures.py`. It reads a lock file
(`corpus/matrix/wild.json` by default, shape
`{fixtures: [{id, url, sha256, size, dest}]}`), downloads to
`tools/wild/<dest>.part`, verifies sha256 (and size when pinned) from disk,
then atomically replaces into `tools/wild/`. The shipped lock starts empty
(`fixtures: []`) and the script exits 0 printing `nothing to do` on an
empty lock — there are no invented URLs or hashes in it.

Rules for filling the lock:

1. Add an entry only from a lawfully redistributable / public source.
2. Download the jar first, hash it locally, then pin `url`, `sha256`,
   `size`, and `dest`. Never pin a hash you did not compute.
3. Run the fetcher from a clean dest dir and confirm `downloaded <id>`
   lines, then scan the fetched jar and capture expectations exactly as
   was done for `manifest-extended.json` (small expect lists, factual
   values only — a jar that fails decompile gets that fact pinned, not a
   wish).
4. Only then promote the fixture into `manifest.json` (or a further
   extended manifest) with its captured expectations.
