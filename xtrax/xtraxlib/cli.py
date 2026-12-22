"""Command line front end for the xtrax driver.

Every command prints one JSON document to stdout and returns 0 when the stage
completed, 1 when it could not run. Human-readable progress goes to stderr
only when --verbose is set.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Optional

from . import decompile as decompile_stage
from . import fingerprint as fingerprint_stage
from . import normalize as normalize_stage
from . import paths, unpack as unpack_stage, verify as verify_stage
from .cache import StageCache
from .util import read_json, sha256_file, write_json

STAGE_NAMES = ("scan", "unpack", "decompile", "normalize", "verify", "run")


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
    key = cache.key("fingerprint", {"rules": rules_version}, tool_ids)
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
    }
    key = cache.key("unpack", params, tool_ids)
    slot = cache.open("unpack", key)
    if slot.hit:
        cached = read_json(slot.directory / "result.json", default=None)
        if (
            isinstance(cached, dict)
            and cached.get("unpack_version") == unpack_stage.UNPACK_VERSION
        ):
            cached["cached"] = True
            write_json(work / "unpack.json", cached)
            return cached

    _verbose(args, f"inspecting archive layout of {jar.name} ({sha[:12]})")
    fp = read_json(work / "fingerprint.json", default=None)
    scan = fp if isinstance(fp, dict) and fp.get("sha256") == sha else None
    result = unpack_stage.analyze(
        jar,
        scan=scan,
        extract=bool(args.extract),
        extract_dir=work / "unpack" / "extracted" if args.extract else None,
    )
    result["cached"] = False
    if not args.no_cache:
        cache.begin(slot)
        write_json(slot.directory / "result.json", result)
        cache.commit(slot)
    write_json(work / "unpack.json", result)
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
    tools = paths.resolve_tools()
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
    decomp = cmd_decompile(args)
    return {
        "stage": "run",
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="xtrax", description="Multitool driver for obfuscated jar recovery."
    )
    parser.add_argument(
        "--verbose", action="store_true", help="progress lines on stderr"
    )
    parser.add_argument(
        "--out", type=Path, default=None, help="write the JSON result to a file"
    )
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

    p_unp = sub.add_parser(
        "unpack", help="detect loaders/packers and inspect archive layout"
    )
    p_unp.add_argument("jar")
    p_unp.add_argument(
        "--extract",
        action="store_true",
        help="extract embedded archives and opaque resources to work dir",
    )
    p_unp.add_argument("--no-scan", action="store_true")
    add_common(p_unp)
    p_unp.set_defaults(func=cmd_unpack)

    p_dec = sub.add_parser(
        "decompile", help="run the decompile cascade and verify the merge"
    )
    p_dec.add_argument("jar")
    p_dec.add_argument(
        "--engine", default="auto", choices=("auto",) + decompile_stage.ENGINES
    )
    p_dec.add_argument(
        "--no-scan",
        action="store_true",
        help="skip fingerprint if absent when choosing javac",
    )
    add_common(p_dec)
    p_dec.set_defaults(func=cmd_decompile)

    p_norm = sub.add_parser(
        "normalize", help="rewrite illegal JVM names in a decompiled tree"
    )
    p_norm.add_argument("jar")
    p_norm.add_argument(
        "--engine", default="auto", choices=("auto",) + decompile_stage.ENGINES
    )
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
    p_ver.add_argument(
        "--dir", default=None, help="source directory (default: work merged src)"
    )
    p_ver.add_argument("--no-scan", action="store_true")
    add_common(p_ver)
    p_ver.set_defaults(func=cmd_verify)

    p_run = sub.add_parser("run", help="scan, decompile cascade, verify")
    p_run.add_argument("jar")
    p_run.add_argument(
        "--engine", default="auto", choices=("auto",) + decompile_stage.ENGINES
    )
    p_run.add_argument("--no-scan", action="store_true")
    add_common(p_run)
    p_run.set_defaults(func=cmd_run)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "no_cache"):
        args.no_cache = False
    if not hasattr(args, "no_scan"):
        args.no_scan = False
    if not hasattr(args, "engine"):
        args.engine = "auto"
    try:
        payload = args.func(args)
    except SystemExit as exc:
        message = str(exc) or "could not run"
        print(message, file=sys.stderr)
        _emit({"stage": args.command, "error": message}, args.out)
        return 1
    except Exception as exc:  # noqa: BLE001 - the CLI must always answer with JSON
        payload = {"stage": args.command, "error": f"{type(exc).__name__}: {exc}"}
        _emit(payload, args.out)
        return 1
    _emit(payload, args.out)
    return 0
