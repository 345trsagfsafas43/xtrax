"""Command line front end for the xtrax driver.

Every command prints one JSON document to stdout and returns 0 when the stage
completed, 1 when it could not run. Human-readable progress goes to stderr
only when --verbose is set.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Optional

from . import (
    decompile as decompile_stage,
    decrypt as decrypt_stage,
    deflatten as deflatten_stage,
    dump as dump_stage,
    fingerprint as fingerprint_stage,
    normalize as normalize_stage,
    patch as patch_stage,
    paths,
    rewrite as rewrite_stage,
    unpack as unpack_stage,
    verify as verify_stage,
)
from .cache import StageCache
from .util import read_json, sha256_file, write_json

STAGE_NAMES = (
    "scan",
    "unpack",
    "patch",
    "decrypt",
    "rewrite",
    "deflatten",
    "dump",
    "decompile",
    "normalize",
    "verify",
    "run",
)


def _emit(payload: dict[str, Any], out: Optional[Path] = None) -> None:
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    print(text)


def _prepare(jar_arg: str) -> tuple[Path, str]:
    jar = Path(jar_arg).expanduser().resolve()
    if not jar.is_file():
        raise SystemExit(f"xtrax: jar not found: {jar}")
    return jar, sha256_file(jar)


def _verbose(args: argparse.Namespace, message: str) -> None:
    if getattr(args, "verbose", False):
        print(f"[xtrax] {message}", file=sys.stderr)


def cmd_info(args: argparse.Namespace) -> dict[str, Any]:
    tools = paths.resolve_tools()
    jdks = verify_stage.discover_jdks()
    return {
        "stage": "info",
        "root": str(paths.ROOT),
        "work": str(paths.WORK),
        "cache": str(paths.CACHE_ROOT),
        "tools": [tool.describe() for tool in tools.values()],
        "jdks": [{"version": version, "home": str(home)} for version, home in jdks],
        "selected_javac": str(verify_stage.javac_for(65) or ""),
    }


def cmd_scan(args: argparse.Namespace) -> dict[str, Any]:
    jar, sha = _prepare(args.jar)
    tools = paths.resolve_tools()
    tool_ids = paths.tool_versions(tools)
    cache = StageCache(sha, enabled=not args.no_cache)
    rules_version = fingerprint_stage.load_rules().get("version", 0)
    # Audit XT-14: transforms inventory is part of scan output; its version
    # must participate in the key or a detector change serves stale results.
    from . import transforms as _transforms_stage

    key = cache.key(
        "fingerprint",
        {"rules": rules_version, "transforms": _transforms_stage.TRANSFORMS_VERSION},
        tool_ids,
    )
    slot = cache.open("fingerprint", key)
    if slot.hit:
        cached = read_json(slot.directory / "result.json", default=None)
        if isinstance(cached, dict):
            cached["cached"] = True
            return cached

    _verbose(args, f"fingerprinting {jar.name} ({sha[:12]})")
    result = fingerprint_stage.scan(jar)
    result["cached"] = False
    if not args.no_cache:
        cache.begin(slot)
        write_json(slot.directory / "result.json", result)
        cache.commit(slot)
    work = paths.jar_work_dir(sha)
    work.mkdir(parents=True, exist_ok=True)
    write_json(work / "fingerprint.json", result)
    return result


def _major_of(args: argparse.Namespace, jar: Path, sha: str) -> Optional[int]:
    fp_path = paths.jar_work_dir(sha) / "fingerprint.json"
    fp = read_json(fp_path, default=None)
    if isinstance(fp, dict) and fp.get("sha256") == sha:
        major = fp.get("class_version", {}).get("newest_major")
        if isinstance(major, int):
            return major
    if args.no_scan:
        return None
    scan = fingerprint_stage.scan(jar)
    work = paths.jar_work_dir(sha)
    work.mkdir(parents=True, exist_ok=True)
    write_json(work / "fingerprint.json", scan)
    major = scan.get("class_version", {}).get("newest_major")
    return major if isinstance(major, int) else None


def cmd_unpack(args: argparse.Namespace) -> dict[str, Any]:
    jar, sha = _prepare(args.jar)
    tools = paths.resolve_tools()
    tool_ids = paths.tool_versions(tools)
    cache = StageCache(sha, enabled=not args.no_cache)
    work = paths.jar_work_dir(sha)
    work.mkdir(parents=True, exist_ok=True)
    params = {
        "unpack_version": unpack_stage.UNPACK_VERSION,
        "extract": bool(args.extract),
        "repack_scuti": bool(getattr(args, "repack_scuti", False)),
    }
    key = cache.key("unpack", params, tool_ids)
    slot = cache.open("unpack", key)
    if slot.hit:
        cached = read_json(slot.directory / "result.json", default=None)
        if isinstance(cached, dict) and cached.get("unpack_version") == unpack_stage.UNPACK_VERSION:
            cached["cached"] = True
            write_json(work / "unpack.json", cached)
            return cached

    _verbose(args, f"inspecting archive layout of {jar.name} ({sha[:12]})")
    fp = read_json(work / "fingerprint.json", default=None)
    scan = fp if isinstance(fp, dict) and fp.get("sha256") == sha else None
    repack_out = None
    if getattr(args, "repack_scuti", False):
        if getattr(args, "out_jar", None):
            repack_out = Path(args.out_jar).expanduser().resolve()
        else:
            repack_out = work / f"{jar.stem}-scuti-recovered.jar"
    result = unpack_stage.analyze(
        jar,
        scan=scan,
        extract=bool(args.extract),
        extract_dir=work / "unpack" / "extracted" if args.extract else None,
        repack_scuti=bool(getattr(args, "repack_scuti", False)),
        repack_out=repack_out,
    )
    result["cached"] = False
    if not args.no_cache:
        cache.begin(slot)
        write_json(slot.directory / "result.json", result)
        cache.commit(slot)
    write_json(work / "unpack.json", result)
    return result


def cmd_patch(args: argparse.Namespace) -> dict[str, Any]:
    jar, sha = _prepare(args.jar)
    rules_path = Path(args.rules).expanduser().resolve()
    if not rules_path.is_file():
        raise SystemExit(f"xtrax: rules file not found: {rules_path}")
    tools = paths.resolve_tools()
    tool_ids = paths.tool_versions(tools)
    cache = StageCache(sha, enabled=not args.no_cache)
    work = paths.jar_work_dir(sha)
    work.mkdir(parents=True, exist_ok=True)
    if args.output:
        output_path = Path(args.output).expanduser().resolve()
    else:
        output_path = work / "patch" / f"{jar.stem}-patched.jar"
    rules_sha = sha256_file(rules_path)
    params = {
        "patch_version": patch_stage.PATCH_VERSION,
        "rules_sha256": rules_sha,
    }
    key = cache.key("patch", params, tool_ids)
    slot = cache.open("patch", key)
    if slot.hit:
        cached = read_json(slot.directory / "result.json", default=None)
        if (
            isinstance(cached, dict)
            and cached.get("stage") == "patch"
            and cached.get("patch_version") == patch_stage.PATCH_VERSION
        ):
            artifact = slot.directory / "patched.jar"
            if not cached.get("changed_classes") or artifact.is_file():
                cached = dict(cached)
                cached["cached"] = True
                cached["jar"] = str(jar)
                if isinstance(cached.get("rules"), dict):
                    cached["rules"] = {**cached["rules"], "path": str(rules_path)}
                if cached.get("changed_classes"):
                    output_path.parent.mkdir(parents=True, exist_ok=True)
                    if artifact.resolve() != output_path.resolve():
                        shutil.copyfile(artifact, output_path)
                    cached["patched_jar"] = str(output_path)
                    cached["patched_sha256"] = sha256_file(output_path)
                else:
                    cached["patched_jar"] = None
                    cached["patched_sha256"] = None
                write_json(work / "patch.json", cached)
                return cached

    _verbose(args, f"patching {jar.name} ({sha[:12]}) with {rules_path.name}")
    result = patch_stage.patch_jar(jar, rules_path, output_path)
    result["cached"] = False
    if not args.no_cache:
        cache.begin(slot)
        write_json(slot.directory / "result.json", result)
        if result.get("patched_jar"):
            shutil.copyfile(result["patched_jar"], slot.directory / "patched.jar")
        cache.commit(
            slot,
            {
                "patch_version": patch_stage.PATCH_VERSION,
                "rules_sha256": rules_sha,
            },
        )
    write_json(work / "patch.json", result)
    return result


def cmd_decrypt(args: argparse.Namespace) -> dict[str, Any]:
    jar, sha = _prepare(args.jar)
    work = paths.jar_work_dir(sha)
    work.mkdir(parents=True, exist_ok=True)
    _verbose(args, f"evaluating decryptors in {jar.name} ({sha[:12]})")
    result = decrypt_stage.evaluate(jar)
    result["cached"] = False
    write_json(work / "decrypt.json", result)
    return result


def cmd_rewrite(args: argparse.Namespace) -> dict[str, Any]:
    jar, sha = _prepare(args.jar)
    work = paths.jar_work_dir(sha)
    work.mkdir(parents=True, exist_ok=True)
    _verbose(args, f"rewriting decryptor calls in {jar.name} ({sha[:12]})")
    report = decrypt_stage.evaluate(jar)
    write_json(work / "decrypt.json", report)
    values = rewrite_stage.values_from_report(jar, report)
    if getattr(args, "out_jar", None):
        out_jar = Path(args.out_jar).expanduser().resolve()
    else:
        out_jar = work / (jar.stem + "-rewritten.jar")
    result = rewrite_stage.rewrite_jar(jar, values, out_jar)
    result["decrypt_found"] = report.get("decryptors_found")
    result["decrypt_evaluated"] = report.get("evaluated")
    result["cached"] = False
    write_json(work / "rewrite.json", result)
    return result


def cmd_deflatten(args: argparse.Namespace) -> dict[str, Any]:
    jar, sha = _prepare(args.jar)
    work = paths.jar_work_dir(sha)
    work.mkdir(parents=True, exist_ok=True)
    if getattr(args, "out_jar", None):
        out_jar = Path(args.out_jar).expanduser().resolve()
    else:
        out_jar = work / (jar.stem + "-deflattened.jar")
    _verbose(args, f"deflattening dispatcher chains in {jar.name} ({sha[:12]})")
    result = deflatten_stage.deflatten_jar(jar, out_jar)
    result["cached"] = False
    write_json(work / "deflatten.json", result)
    return result


def cmd_dump(args: argparse.Namespace) -> dict[str, Any]:
    jar, sha = _prepare(args.jar)
    work = paths.jar_work_dir(sha)
    work.mkdir(parents=True, exist_ok=True)
    if getattr(args, "out_dir", None):
        out_dir = Path(args.out_dir).expanduser().resolve()
    else:
        out_dir = work / "dump" / "classes"
    _verbose(args, f"dumping loaded classes from {jar.name} ({sha[:12]})")
    result = dump_stage.dump_jar(
        jar,
        out_dir=out_dir,
        timeout_s=args.timeout,
        main_class=args.main_class,
        require_ack=getattr(args, "require_ack", False),
        ack=getattr(args, "ack", False),
    )
    result["cached"] = False
    write_json(work / "dump.json", result)
    return result


def cmd_decompile(args: argparse.Namespace) -> dict[str, Any]:
    jar, sha = _prepare(args.jar)
    tools = paths.resolve_tools()
    tool_ids = paths.tool_versions(tools)
    cache = StageCache(sha, enabled=not args.no_cache)
    major = _major_of(args, jar, sha)
    work = paths.jar_work_dir(sha)
    work.mkdir(parents=True, exist_ok=True)

    if args.engine == "auto":
        engines = list(decompile_stage.ENGINES)
    else:
        engines = [args.engine]
    _verbose(args, f"decompiling {jar.name} with {','.join(engines)} (major {major})")
    return decompile_stage.cascade(
        jar,
        major,
        work,
        tools,
        cache,
        tool_ids,
        engines=engines,
        use_cache=not args.no_cache,
    )


def cmd_normalize(args: argparse.Namespace) -> dict[str, Any]:
    jar, sha = _prepare(args.jar)
    tools = paths.resolve_tools()
    tool_ids = paths.tool_versions(tools)
    cache = StageCache(sha, enabled=not args.no_cache)
    work = paths.jar_work_dir(sha)
    work.mkdir(parents=True, exist_ok=True)

    if args.dir:
        src_dir = Path(args.dir).expanduser().resolve()
        if not src_dir.is_dir():
            raise SystemExit(f"xtrax: source dir not found: {src_dir}")
        out_dir = work / "normalize" / "src"
        result = normalize_stage.normalize_tree(src_dir, out_dir)
        maps = result.pop("maps", {})
        write_json(
            work / "normalize" / "map.json",
            {"map_version": result.get("map_version"), **maps},
        )
        result["cached"] = False
    else:
        engine = args.engine
        if engine == "auto":
            engine = next(
                (
                    cand
                    for cand in decompile_stage.ENGINES
                    if (cache.base / ("decompile-" + cand) / "src").is_dir()
                ),
                "",
            )
            if not engine:
                raise SystemExit(
                    "xtrax: no cached decompile tree; run decompile first or pass --dir"
                )
        raw_dir = cache.base / ("decompile-" + engine) / "src"
        if not raw_dir.is_dir():
            raise SystemExit(f"xtrax: no cached {engine} decompile tree for {jar.name}")
        _verbose(args, f"normalizing {engine} tree for {jar.name}")
        result = dict(
            normalize_stage.normalize_cached(
                cache, engine, raw_dir, tool_ids, use_cache=not args.no_cache
            )
        )
        result["engine"] = engine
        write_json(work / f"normalize-{engine}.json", result)

    result["jar"] = str(jar)
    result["sha256"] = sha
    return result


def cmd_verify(args: argparse.Namespace) -> dict[str, Any]:
    jar, sha = _prepare(args.jar)
    major = _major_of(args, jar, sha)
    work = paths.jar_work_dir(sha)
    if args.dir:
        src_dir = Path(args.dir).expanduser().resolve()
    else:
        src_dir = work / "src"
    out_dir = work / "verify-classes"
    _verbose(args, f"verifying {src_dir} against {jar.name} (major {major})")
    result = verify_stage.compile_tree(src_dir, jar, out_dir, major=major)
    result["summary"] = verify_stage.summarize(result)
    result["jar"] = str(jar)
    result["sha256"] = sha
    write_json(work / "verify.json", result)
    return result


def cmd_run(args: argparse.Namespace) -> dict[str, Any]:
    started = time.monotonic()
    scan = cmd_scan(args)
    args.no_scan = False
    if not hasattr(args, "extract"):
        args.extract = False
    unpack = cmd_unpack(args)
    stages = ["scan", "unpack"]
    patch: Optional[dict[str, Any]] = None
    run_jar = getattr(args, "jar", None)
    if getattr(args, "rules", None):
        if not hasattr(args, "output"):
            args.output = None
        patch = cmd_patch(args)
        stages.append("patch")
        patched = patch.get("patched_jar")
        if patched:
            # Decompile the patched artifact, not the original input:
            # cmd_decompile reads args.jar, so point it at the patch output.
            run_jar = patched
    had_jar_attr = hasattr(args, "jar")
    orig_jar = getattr(args, "jar", None)
    if run_jar is not None:
        args.jar = str(run_jar)
    try:
        decomp = cmd_decompile(args)
    finally:
        if had_jar_attr:
            args.jar = orig_jar
    stages.append("decompile")
    payload: dict[str, Any] = {
        "stage": "run",
        "stages": stages,
        "jar": scan.get("jar"),
        "sha256": scan.get("sha256"),
        "fingerprint": {
            "family": scan.get("verdict", {}).get("family"),
            "label": scan.get("verdict", {}).get("label"),
            "confidence": scan.get("verdict", {}).get("confidence"),
            "markers": scan.get("verdict", {}).get("markers", []),
            "tags": [t["id"] for t in scan.get("tags", [])],
            "classes": scan.get("archive", {}).get("classes"),
            "newest_jdk": scan.get("class_version", {}).get("newest_jdk"),
        },
        "unpack": {
            "stage": unpack.get("stage"),
            "unpack_version": unpack.get("unpack_version"),
            "cached": unpack.get("cached"),
            "seconds": unpack.get("seconds"),
            "archive": unpack.get("archive"),
            "loaders": unpack.get("loaders"),
            "suspicious": unpack.get("suspicious"),
            "mixin": unpack.get("mixin"),
            "tags": unpack.get("tags"),
            "extracted": unpack.get("extracted"),
        },
        "decompile": {
            "pipeline": decomp.get("pipeline"),
            "map_version": decomp.get("map_version"),
            "engines": [
                {
                    "engine": e.get("engine"),
                    "ran": e.get("ran"),
                    "cached": e.get("cached"),
                    "files": e.get("files"),
                    "norm_files": e.get("norm_files"),
                    "normalize": {
                        k: (e.get("normalize") or {}).get(k)
                        for k in ("files", "renamed_files", "tokens_rewritten")
                    },
                    "verify": e.get("verify"),
                    "seconds": e.get("seconds"),
                }
                for e in decomp.get("engines", [])
            ],
            "merged": decomp.get("merged"),
            "chosen": decomp.get("chosen"),
            "unresolved_classes": decomp.get("unresolved_classes"),
        },
        "artifacts": {
            "work_dir": str(paths.jar_work_dir(scan.get("sha256", ""))),
            "merged_src": decomp.get("merged", {}).get("dir"),
        },
        "seconds": round(time.monotonic() - started, 3),
    }
    if patch is not None:
        payload["patch"] = {
            "stage": patch.get("stage"),
            "ok": patch.get("ok"),
            "rules": patch.get("rules"),
            "applied_count": patch.get("applied_count"),
            "skipped_count": patch.get("skipped_count"),
            "error_count": patch.get("error_count"),
            "changed_classes": patch.get("changed_classes"),
            "changed_entries": patch.get("changed_entries"),
            "patched_jar": patch.get("patched_jar"),
            "patched_sha256": patch.get("patched_sha256"),
            "cached": patch.get("cached"),
            "seconds": patch.get("seconds"),
        }
    return payload


def build_parser() -> argparse.ArgumentParser:
    parser = _JsonArgumentParser(
        prog="xtrax", description="Multitool driver for obfuscated jar recovery."
    )
    parser.add_argument("--verbose", action="store_true", help="progress lines on stderr")
    parser.add_argument("--out", type=Path, default=None, help="write the JSON result to a file")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--no-cache",
            action="store_true",
            help="ignore and do not write stage cache",
        )

    p_info = sub.add_parser("info", help="list resolved tools and JDKs")
    p_info.set_defaults(func=cmd_info)

    p_scan = sub.add_parser("scan", help="fingerprint a jar")
    p_scan.add_argument("jar")
    add_common(p_scan)
    p_scan.set_defaults(func=cmd_scan)

    p_unp = sub.add_parser("unpack", help="detect loaders/packers and inspect archive layout")
    p_unp.add_argument("jar")
    p_unp.add_argument(
        "--extract",
        action="store_true",
        help="extract embedded archives and opaque resources to work dir",
    )
    p_unp.add_argument(
        "--repack-scuti",
        action="store_true",
        help="write a recovered jar with Scuti XOR blobs decoded to .class entries",
    )
    p_unp.add_argument(
        "--out-jar", default=None, help="recovered jar output path (with --repack-scuti)"
    )
    p_unp.add_argument("--no-scan", action="store_true")
    add_common(p_unp)
    p_unp.set_defaults(func=cmd_unpack)

    p_patch = sub.add_parser("patch", help="apply declarative bytecode rules to a jar")
    p_patch.add_argument("jar")
    p_patch.add_argument("--rules", required=True, help="path to patch rules JSON")
    p_patch.add_argument(
        "--output",
        "-o",
        default=None,
        help="patched jar path (default: work/runs/<sha16>/patch/<stem>-patched.jar)",
    )
    add_common(p_patch)
    p_patch.set_defaults(func=cmd_patch)

    p_dcy = sub.add_parser("decrypt", help="evaluate static string decryptors in a jar")
    p_dcy.add_argument("jar")
    add_common(p_dcy)
    p_dcy.set_defaults(func=cmd_decrypt)

    p_dump = sub.add_parser(
        "dump", help="run a jar under the class-dump agent and collect loaded class bytes"
    )
    p_dump.add_argument("jar")
    p_dump.add_argument("--main-class", default=None, help="main class (default: jar manifest)")
    p_dump.add_argument("--timeout", type=int, default=60, help="target timeout in seconds")
    p_dump.add_argument("--out-dir", default=None, help="dumped classes directory")
    p_dump.add_argument(
        "--require-ack",
        action="store_true",
        help="refuse to run when preflight warnings exist unless --ack is given",
    )
    p_dump.add_argument(
        "--ack",
        action="store_true",
        help="acknowledge preflight warnings (natives/embedded jars)",
    )
    add_common(p_dump)
    p_dump.set_defaults(func=cmd_dump)

    p_rw = sub.add_parser("rewrite", help="replace constant decryptor calls with ldc plaintexts")
    p_rw.add_argument("jar")
    p_rw.add_argument("--out-jar", default=None, help="rewritten jar output path")
    add_common(p_rw)
    p_rw.set_defaults(func=cmd_rewrite)

    p_df = sub.add_parser(
        "deflatten", help="linearize acyclic dispatcher-flattened methods into an output jar"
    )
    p_df.add_argument("jar")
    p_df.add_argument("--out-jar", default=None, help="deflattened jar output path")
    add_common(p_df)
    p_df.set_defaults(func=cmd_deflatten)

    p_dec = sub.add_parser("decompile", help="run the decompile cascade and verify the merge")
    p_dec.add_argument("jar")
    p_dec.add_argument("--engine", default="auto", choices=("auto",) + decompile_stage.ENGINES)
    p_dec.add_argument(
        "--no-scan",
        action="store_true",
        help="skip fingerprint if absent when choosing javac",
    )
    add_common(p_dec)
    p_dec.set_defaults(func=cmd_decompile)

    p_norm = sub.add_parser("normalize", help="rewrite illegal JVM names in a decompiled tree")
    p_norm.add_argument("jar")
    p_norm.add_argument("--engine", default="auto", choices=("auto",) + decompile_stage.ENGINES)
    p_norm.add_argument(
        "--dir",
        default=None,
        help="normalize this source directory instead of a cache tree",
    )
    p_norm.add_argument("--no-scan", action="store_true")
    add_common(p_norm)
    p_norm.set_defaults(func=cmd_normalize)

    p_ver = sub.add_parser("verify", help="compile a source tree against the jar")
    p_ver.add_argument("jar")
    p_ver.add_argument("--dir", default=None, help="source directory (default: work merged src)")
    p_ver.add_argument("--no-scan", action="store_true")
    add_common(p_ver)
    p_ver.set_defaults(func=cmd_verify)

    p_run = sub.add_parser("run", help="scan, unpack, optional patch, decompile cascade")
    p_run.add_argument("jar")
    p_run.add_argument("--engine", default="auto", choices=("auto",) + decompile_stage.ENGINES)
    p_run.add_argument(
        "--rules",
        default=None,
        help="patch rules JSON; when set, patch runs before decompile and writes the patched jar",
    )
    p_run.add_argument("--no-scan", action="store_true")
    add_common(p_run)
    p_run.set_defaults(func=cmd_run)

    return parser


class _JsonArgumentParser(argparse.ArgumentParser):
    """Audit XT-06: usage errors emit the JSON envelope, not stderr prose.

    ``--help`` stays human-readable prose (the one documented exception);
    unknown flags / missing args / bad values go through the same
    ``{"stage", "error"}`` shape as runtime failures, exit 1.
    """

    def error(self, message: str) -> None:  # noqa: D102 - argparse hook
        stage = "fingerprint"
        argv = sys.argv[1:]
        for token in argv:
            if token in STAGE_NAMES or token == "scan":
                stage = "fingerprint" if token == "scan" else token
                break
            if token.startswith("-"):
                continue
        print(message, file=sys.stderr)
        _emit({"stage": stage, "error": f"usage: {message}"})
        raise SystemExit(1)


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # --help exits 0 via argparse prose; usage errors already emitted
        # JSON through _JsonArgumentParser.error. Preserve both codes.
        return int(exc.code or 0)
    if not hasattr(args, "no_cache"):
        args.no_cache = False
    if not hasattr(args, "no_scan"):
        args.no_scan = False
    if not hasattr(args, "engine"):
        args.engine = "auto"
    stage_name = "fingerprint" if args.command == "scan" else args.command
    try:
        payload = args.func(args)
    except SystemExit as exc:
        message = str(exc) or "could not run"
        print(message, file=sys.stderr)
        _emit({"stage": stage_name, "error": message}, args.out)
        return 1
    except Exception as exc:  # noqa: BLE001 - the CLI must always answer with JSON
        payload = {"stage": stage_name, "error": f"{type(exc).__name__}: {exc}"}
        _emit(payload, args.out)
        return 1
    _emit(payload, args.out)
    return 0
