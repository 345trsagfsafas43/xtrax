# xtrax

`xtrax` is an AI-facing CLI toolkit for Java `.jar` files: fingerprint the obfuscator,
inspect archive/loader layout, decompile with a 4-engine JVM cascade, rewrite illegal JVM
names into legal Java identifiers, verify recovered source with `javac`, and apply
declarative bytecode patch rules. Every command prints one JSON object on stdout, every
stage is addressable on its own, and stage results are cached by content hash.

The project was renamed from `mt`. `C:\Users\Daniel\Downloads\jarforge-mt` is an old
read-only snapshot from before the rename — do not develop there.
The Python driver version constant still reads `0.1.6` (`paths.DRIVER_VERSION`); the
Python project and Rust crate declare `0.2.0`.

Full working reference: **[XTRAX.md](XTRAX.md)** — layout, commands, JSON contract, stage
versions, what each stage really does, feature status, test list, coverage limits.

## Quick start

```
xtrax.cmd info
python xtrax.py scan corpus\plain\sample.jar
python xtrax.py unpack corpus\branchlock\sample-bl.jar [--extract]
python xtrax.py decompile corpus\plain\sample.jar [--engine auto|vineflower|cfr|procyon|jadx]
python xtrax.py normalize corpus\plain\sample.jar --engine vineflower
python xtrax.py verify corpus\plain\sample.jar [--dir <src-dir>]
python xtrax.py patch corpus\plain\sample.jar --rules corpus\configs\patch-plain.json
python xtrax.py run corpus\plain\sample.jar
```

Global options (`--out <file>`, `--verbose`) go **before** the subcommand.
Exit `0` = stage returned JSON; exit `1` = could not run (`{"stage","error"}` on stdout).
Cache: `work/cache/<aa>/<sha256>/<stage>/`; per-jar outputs: `work/runs/<sha256[:16]>/`.

Other entry points:

- Dashboard: `python xtrax\progress_server.py --port 8765 --host 127.0.0.1 --open`
  (live grades derived from the real work tree and selftest probes).
- MCP server: `python -m xtraxlib.mcp` (newline JSON-RPC 2.0 on stdio, 10 `xtrax_*` tools,
  long stages run as background jobs).
- Updater: `python -m xtraxlib.updater selftest|verify|stage|rollback` (Ed25519-signed
  manifests, schema 1, atomic switch with rollback).
- Rust driver: `xtrax\target\release\xtrax.exe info|scan <jar>` — crate `xtrax` 0.2.0,
  scan/fingerprint only, release exe ~330 KB.

## Tests

```
& "C:\Users\Daniel\AppData\Local\Programs\Python\Python311\python.exe" -X utf8 -m pytest xtrax\tests -q
```

rust parity tests skip when `xtrax\target\release\xtrax.exe` is not built.

## Layout

```
xtrax/            Python driver (xtraxlib/), rules/, java/DiagCompile, Rust src/, tests/
corpus/           synthetic license-check client, plain/branchlock/skidfuscator jars, configs
docs/             evidence payloads from earlier runs
tools/ vendor/    local JDKs and tool jars (gitignored)
work/             cache/, runs/, probe artifacts (gitignored)
```

Not yet supported: packed/encrypted class decryption, signature-aware patching, Kotlin/Scala
metadata, Android/dex, JDK 22+ class files beyond the installed JDK. See XTRAX.md §6.
