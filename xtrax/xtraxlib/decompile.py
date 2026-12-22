"""Stage 3: decompile cascade.

Runs each decompiler over the whole jar into its own cached directory,
verifies that directory with javac, then merges per class: the first engine in
cascade order whose source file has no source-level compile errors wins.

The cascade order is cheap-and-good first: Vineflower, CFR, Procyon, jadx.
Each engine's verified directory is cached under the jar hash, so a rerun
costs one directory stat.
"""

from __future__ import annotations

import concurrent.futures
import shutil
import time
import zipfile
from pathlib import Path
from typing import Any, Optional

from . import paths, verify
from .cache import StageCache
from .util import (
    ensure_dir,
    read_json,
    relpath,
    reset_dir,
    run,
    sha256_json,
    write_json,
)

ENGINES: tuple[str, ...] = ("vineflower", "cfr", "procyon", "jadx")

ENGINE_LABELS = {
    "vineflower": "Vineflower 1.12.0",
    "cfr": "CFR 0.152",
    "procyon": "Procyon 0.6.0",
    "jadx": "jadx 1.5.7",
}

ENGINE_TIMEOUTS = {
    "vineflower": 900,
    "cfr": 900,
    "procyon": 300,
    "jadx": 900,
}


def engine_command(
    engine: str, tools: dict, jar: Path, out_dir: Path
) -> Optional[list[str]]:
    java_tool = tools.get("java")
    if not java_tool or not java_tool.available:
        return None
    java = str(java_tool.path)
    tool = tools.get(engine)
    if not tool or not tool.available:
        return None
    if engine == "vineflower":
        return [
            java,
            "-Xmx2g",
            "-jar",
            str(tool.path),
            "--silent",
            str(jar),
            str(out_dir),
        ]
    if engine == "cfr":
        return [
            java,
            "-Xmx2g",
            "-jar",
            str(tool.path),
            str(jar),
            "--outputdir",
            str(out_dir),
            "--silent",
            "true",
        ]
    if engine == "procyon":
        return [java, "-Xmx2g", "-jar", str(tool.path), str(jar), "-o", str(out_dir)]
    if engine == "jadx":
        return [
            java,
            "-Xmx2g",
            "-cp",
            str(tool.path),
            tool.main or "jadx.cli.JadxCLI",
            "-d",
            str(out_dir),
            "--no-res",
            str(jar),
        ]
    return None


def _java_sources(src_dir: Path) -> list[Path]:
    if not src_dir.is_dir():
        return []
    return sorted(p for p in src_dir.rglob("*.java") if p.is_file())


def class_key(path: Path, src_dir: Path) -> str:
    rel = path.relative_to(src_dir).as_posix()
    if rel.startswith("sources/"):
        rel = rel[len("sources/") :]
    if rel.endswith(".java"):
        rel = rel[: -len(".java")]
    return rel


def fold_inner_key(key: str) -> str:
    """Outer class key for an inner-class name (`pkg/Foo$1` -> `pkg/Foo`)."""
    head, sep, simple = key.rpartition("/")
    if "$" in simple:
        simple = simple.split("$", 1)[0]
        return f"{head}/{simple}" if sep else simple
    return key


def map_to_jar(index: dict[str, Path], jar_keys: set[str]) -> dict[str, Path]:
    """Keep engine files that correspond to a class in the input jar.

    An exact binary-name match wins. Engines that emit an inner class as its
    own file are folded onto the outer class only when the outer class exists
    and the exact name does not. Files for classes that are not in the jar
    (jadx decompiles shaded jars found under META-INF/jars) are dropped.
    """
    mapped: dict[str, Path] = {}
    for key, path in index.items():
        if key in jar_keys:
            mapped[key] = path
            continue
        folded = fold_inner_key(key)
        if folded != key and folded in jar_keys and folded not in mapped:
            mapped[folded] = path
    return mapped


def jar_class_keys(jar: Path) -> set[str]:
    """Class keys that exist in the input jar itself.

    jadx also decompiles classes from archives nested inside the input
    (shaded jars under META-INF/jars); those are not part of this jar's
    class set and are filtered out of the merge.
    """
    with zipfile.ZipFile(jar) as zf:
        return {
            name[: -len(".class")]
            for name in zf.namelist()
            if name.endswith(".class") and not name.startswith("META-INF/versions/")
        }


def index_sources(src_dir: Path) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for path in _java_sources(src_dir):
        out[class_key(path, src_dir)] = path
    return out


def _run_engine(
    engine: str,
    jar: Path,
    major: Optional[int],
    tools: dict,
    cache: StageCache,
    tool_ids: dict[str, str],
    use_cache: bool = True,
) -> dict[str, Any]:
    started = time.monotonic()
    params = {"engine": engine, "jar_sha": cache.jar_sha256}
    key = cache.key("decompile-" + engine, params, tool_ids)
    slot = cache.open("decompile-" + engine, key)
    src_dir = slot.directory / "src"
    classes_dir = slot.directory / "classes"
    result_path = slot.directory / "result.json"

    if use_cache and slot.hit and (result_path.is_file() or src_dir.is_dir()):
        cached = read_json(result_path, default=None)
        if isinstance(cached, dict) and cached.get("engine") == engine:
            cached = dict(cached)
            cached["cached"] = True
            cached["seconds"] = round(time.monotonic() - started, 3)
            return cached

    cmd = engine_command(engine, tools, jar, src_dir)
    if cmd is None:
        return {
            "engine": engine,
            "label": ENGINE_LABELS.get(engine, engine),
            "ran": False,
            "cached": False,
            "error": "tool or java runtime missing",
            "files": 0,
            "seconds": round(time.monotonic() - started, 3),
        }

    cache.begin(slot)
    ensure_dir(src_dir)
    proc = run(cmd, timeout=ENGINE_TIMEOUTS.get(engine, 1200))

    files = _java_sources(src_dir)
    verify_result: dict[str, Any] = {"files": 0}
    if files:
        verify_result = verify.compile_tree(
            src_dir,
            jar,
            classes_dir,
            major=major,
            timeout=1800,
        )

    summary = verify.summarize(verify_result)
    result: dict[str, Any] = {
        "engine": engine,
        "label": ENGINE_LABELS.get(engine, engine),
        "ran": True,
        "cached": False,
        "rc": proc.rc,
        "timed_out": proc.timed_out,
        "files": len(files),
        "verify": summary,
        "source_error_files": verify_result.get("source_error_files", []),
        "dependency_error_files": verify_result.get("dependency_error_files", []),
        "by_key": verify_result.get("by_key", {}),
        "samples": verify_result.get("samples", [])[:8],
        "stderr_tail": proc.brief(300),
        "seconds": round(time.monotonic() - started, 3),
    }
    if result["source_error_files"]:
        write_json(slot.directory / "source-errors.json", result["source_error_files"])
    write_json(result_path, result)
    cache.commit(slot, {"engine": engine})
    return result


def cascade(
    jar: Path,
    major: Optional[int],
    work_dir: Path,
    tools: dict,
    cache: StageCache,
    tool_ids: dict[str, str],
    engines: Optional[list[str]] = None,
    use_cache: bool = True,
) -> dict[str, Any]:
    started = time.monotonic()
    order = [e for e in (engines or list(ENGINES))]
    results: list[dict[str, Any]] = []
    indexes: dict[str, dict[str, Path]] = {}
    error_sets: dict[str, set[str]] = {}

    jar_keys = jar_class_keys(jar)
    all_keys: set[str] = set(jar_keys)

    # Engines are independent processes; run them together so wall time is
    # the slowest engine rather than the sum of all four.
    results_by_engine: dict[str, dict[str, Any]] = {}
    workers = max(1, len(order))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(
                _run_engine, engine, jar, major, tools, cache, tool_ids, use_cache
            ): engine
            for engine in order
        }
        for future in concurrent.futures.as_completed(futures):
            engine = futures[future]
            results_by_engine[engine] = future.result()

    for engine in order:
        result = results_by_engine[engine]
        results.append(result)
        src_dir = cache.base / ("decompile-" + engine) / "src"
        if result.get("ran"):
            indexes[engine] = map_to_jar(index_sources(src_dir), jar_keys)
            error_sets[engine] = set(result.get("source_error_files", []))
        else:
            indexes[engine] = {}
            error_sets[engine] = set()

    merged_dir = work_dir / "src"
    reset_dir(merged_dir)
    chosen: dict[str, str] = {}
    chosen_counts: dict[str, int] = {e: 0 for e in order}
    unresolved: list[str] = []

    for key in sorted(all_keys):
        picked = False
        for engine in order:
            path = indexes[engine].get(key)
            if path is None:
                continue
            rel = path.relative_to(
                cache.base / ("decompile-" + engine) / "src"
            ).as_posix()
            if rel in error_sets[engine]:
                continue
            dest = merged_dir / (key + ".java")
            ensure_dir(dest.parent)
            shutil.copy2(path, dest)
            chosen[key] = engine
            chosen_counts[engine] += 1
            picked = True
            break
        if not picked:
            if "$" in key and key.split("$", 1)[0] in chosen:
                continue
            unresolved.append(key)

    merged_verify = {"files": 0}
    if chosen:
        merged_verify = verify.compile_tree(
            merged_dir,
            jar,
            work_dir / "merged-classes",
            major=major,
            timeout=1800,
        )

    report: dict[str, Any] = {
        "stage": "decompile",
        "jar": str(jar),
        "sha256": cache.jar_sha256,
        "cascade_order": order,
        "engines": results,
        "merged": {
            "dir": str(merged_dir),
            "files": len(chosen),
            "verify": verify.summarize(merged_verify),
            "samples": merged_verify.get("samples", [])[:12],
        },
        "chosen": chosen_counts,
        "jar_classes": len(jar_keys),
        "unresolved_classes": len(unresolved),
        "unresolved_sample": unresolved[:20],
        "seconds": round(time.monotonic() - started, 3),
    }
    write_json(work_dir / "decompile.json", report)
    write_json(work_dir / "chosen.json", chosen)
    return report
