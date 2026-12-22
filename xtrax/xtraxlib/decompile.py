"""Stage 3: decompile cascade.

Runs each decompiler over the whole jar into its own cached directory,
verifies that directory with javac, then merges per class: the first engine in
cascade order whose source file has no source-level compile errors wins.

The cascade order is cheap-and-good first: Vineflower, CFR, Procyon, jadx.
Each engine's verified directory is cached under the jar hash, so a rerun
costs one directory stat.

Pre-flight limits
-----------------
Before any engine launches, the jar is measured from its zip central directory
only (nothing is extracted). A jar over any threshold is rejected immediately
with ``limited: true`` and a ``note`` naming the limit and the measured value,
instead of grinding through engine timeouts. Thresholds are read from the
environment on every call:

``XTRAX_MAX_CLASSES``
    Maximum ``.class`` entries (default 5000).
``XTRAX_MAX_JAR_BYTES``
    Maximum jar file size in bytes (default 209715200 = 200 MB).
``XTRAX_MAX_UNCOMPRESSED_BYTES``
    Maximum sum of declared uncompressed entry sizes (default 1073741824 = 1 GB).
``XTRAX_MAX_ENTRIES``
    Maximum zip entries of any kind (default 200000), a zip-bomb grind guard.

A value that is not a positive integer (empty, non-numeric, zero, negative)
falls back to its default, so a typo cannot disable the guard.
"""

from __future__ import annotations

import concurrent.futures
import os
import re
import shutil
import time
import zipfile
from pathlib import Path
from typing import Any, Optional

from . import normalize, paths, progress, verify
from .cache import StageCache
from .util import (
    ensure_dir,
    read_json,
    reset_dir,
    run,
    write_json,
)

# Bump when the cached per-engine artifact changes shape: older slots are
# ignored and rerun rather than trusted with a different verify schema.
PIPELINE_VERSION = 2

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

# Pre-flight thresholds. Decompiling is the most expensive stage (four engines
# over the whole jar, then a merged javac verify), so oversized inputs fail
# fast from the central directory alone. See the module docstring for the env
# names and the invalid-value fallback rule.
DEFAULT_MAX_CLASSES = 5000
DEFAULT_MAX_JAR_BYTES = 200 * 1024 * 1024
DEFAULT_MAX_UNCOMPRESSED_BYTES = 1024 * 1024 * 1024
DEFAULT_MAX_ENTRIES = 200_000

LIMIT_ENV: dict[str, tuple[str, int]] = {
    "max_classes": ("XTRAX_MAX_CLASSES", DEFAULT_MAX_CLASSES),
    "max_jar_bytes": ("XTRAX_MAX_JAR_BYTES", DEFAULT_MAX_JAR_BYTES),
    "max_uncompressed_bytes": (
        "XTRAX_MAX_UNCOMPRESSED_BYTES",
        DEFAULT_MAX_UNCOMPRESSED_BYTES,
    ),
    "max_entries": ("XTRAX_MAX_ENTRIES", DEFAULT_MAX_ENTRIES),
}


def _env_limit(name: str, default: int) -> int:
    """Positive integer from the environment, else the default."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    text = raw.strip()
    if not text:
        return default
    try:
        value = int(text, 10)
    except ValueError:
        return default
    return value if value > 0 else default


def limits_from_env() -> dict[str, int]:
    """Current pre-flight limits, re-read from the environment on every call."""
    return {key: _env_limit(env, default) for key, (env, default) in LIMIT_ENV.items()}


def check_limits(jar: Path, limits: Optional[dict[str, int]] = None) -> dict[str, Any]:
    """Measure a jar cheaply and report which decompile limits it violates.

    Only the zip central directory is read (no entry is decompressed) plus the
    jar's own file size. Central-directory sizes are attacker-controlled for a
    hostile zip, but they are exactly what the engines will expand against.
    """
    if limits is None:
        applied = limits_from_env()
    else:
        # Explicit limits are complete: missing or non-positive keys take the
        # built-in default, not the environment.
        applied = {}
        for key, (_, default) in LIMIT_ENV.items():
            value = limits.get(key, default)
            applied[key] = value if isinstance(value, int) and value > 0 else default
    jar_bytes = jar.stat().st_size
    class_count = 0
    entry_count = 0
    uncompressed_bytes = 0
    with zipfile.ZipFile(jar) as zf:
        for info in zf.infolist():
            entry_count += 1
            uncompressed_bytes += info.file_size
            if info.filename.endswith(".class"):
                class_count += 1

    checks = (
        ("max_classes", "class_count", "classes"),
        ("max_entries", "entry_count", "entries"),
        ("max_jar_bytes", "jar_bytes", "jar bytes"),
        ("max_uncompressed_bytes", "uncompressed_bytes", "uncompressed bytes"),
    )
    measured = {
        "class_count": class_count,
        "entry_count": entry_count,
        "jar_bytes": jar_bytes,
        "uncompressed_bytes": uncompressed_bytes,
    }
    tripped: list[dict[str, Any]] = []
    for limit_key, measure_key, label in checks:
        env_name, default = LIMIT_ENV[limit_key]
        threshold = int(applied.get(limit_key, default))
        value = measured[measure_key]
        if value > threshold:
            tripped.append(
                {
                    "limit": limit_key,
                    "env": env_name,
                    "value": value,
                    "threshold": threshold,
                    "message": f"{label} {value} > {threshold} ({env_name})",
                }
            )
    note: Optional[str] = None
    if tripped:
        note = "decompile limit exceeded: " + "; ".join(item["message"] for item in tripped)
    return {
        "class_count": class_count,
        "entry_count": entry_count,
        "jar_bytes": jar_bytes,
        "uncompressed_bytes": uncompressed_bytes,
        "limits": applied,
        "tripped": tripped,
        "limited": bool(tripped),
        "note": note,
    }


def engine_command(engine: str, tools: dict, jar: Path, out_dir: Path) -> Optional[list[str]]:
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


LOADED_FROM_RE = re.compile(r"JADX INFO: loaded from:\s*.+:([^\s:]+)\.class")


def loaded_from_key(path: Path) -> Optional[str]:
    """Original jar class key recorded in a jadx-renamed source header."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")[:65536]
    except OSError:
        return None
    match = LOADED_FROM_RE.search(text)
    return match.group(1) if match else None


def jar_raw_index(raw_src: Path, jar_keys: set[str]) -> dict[str, str]:
    """Map jar class key -> raw engine class key.

    Exact keys win (vineflower/cfr/procyon emit jar keys as paths). jadx
    renames paths and records the original key in a ``loaded from`` comment.
    An inner-class file with no jar entry folds onto its outer class.
    """
    out: dict[str, str] = {}
    for raw_key, path in index_sources(raw_src).items():
        orig = loaded_from_key(path) or raw_key
        if orig in jar_keys:
            out.setdefault(orig, raw_key)
            continue
        folded = fold_inner_key(orig)
        if folded != orig and folded in jar_keys:
            out.setdefault(folded, raw_key)
    return out


def normalized_index(
    raw_src: Path, norm_src: Path, map_doc: dict[str, Any], jar_keys: set[str]
) -> dict[str, str]:
    """Map jar class key -> normalized class key (slash path, no .java)."""
    class_keys = map_doc.get("class_keys")
    if not isinstance(class_keys, dict):
        class_keys = {}
    out: dict[str, str] = {}
    for jar_key, raw_key in jar_raw_index(raw_src, jar_keys).items():
        norm_key = class_keys.get(raw_key, raw_key)
        if (norm_src / (norm_key + ".java")).is_file():
            out[jar_key] = norm_key
    return out


def _normalize_summary(
    norm_result: dict[str, Any], aliases: dict[str, dict[str, str]]
) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    keys = (
        "stage",
        "map_version",
        "files",
        "renamed_files",
        "aliases",
        "package_segments",
        "renamed_package_segments",
        "class_names",
        "renamed_class_names",
        "generic_names",
        "tokens_rewritten",
        "vf_constructors_fixed",
        "map",
        "cached",
        "seconds",
    )
    for key in keys:
        if key == "aliases":
            summary[key] = aliases or {}
        elif key in norm_result:
            summary[key] = norm_result[key]
    return summary


def _norm_signature(summary: dict[str, Any]) -> tuple[Any, ...]:
    return (
        summary.get("map_version"),
        summary.get("files"),
        summary.get("renamed_files"),
        summary.get("tokens_rewritten"),
        summary.get("vf_constructors_fixed"),
    )


def _run_engine(
    engine: str,
    jar: Path,
    major: Optional[int],
    tools: dict,
    cache: StageCache,
    tool_ids: dict[str, str],
    use_cache: bool = True,
    jar_keys: Optional[set[str]] = None,
) -> dict[str, Any]:
    started = time.monotonic()
    stage = "decompile-" + engine
    params = {
        "engine": engine,
        "jar_sha": cache.jar_sha256,
        "pipeline": PIPELINE_VERSION,
        "map_version": normalize.MAP_VERSION,
    }
    key = cache.key(stage, params, tool_ids)
    slot = cache.open(stage, key)
    src_dir = slot.directory / "src"
    classes_dir = slot.directory / "classes"
    result_path = slot.directory / "result.json"

    cached: Optional[dict[str, Any]] = None
    if use_cache and slot.hit and result_path.is_file() and src_dir.is_dir():
        loaded = read_json(result_path, default=None)
        if (
            isinstance(loaded, dict)
            and loaded.get("engine") == engine
            and int(loaded.get("pipeline") or 0) == PIPELINE_VERSION
            and loaded.get("ran")
        ):
            cached = loaded

    keys_for_aliases = jar_keys if jar_keys is not None else jar_class_keys(jar)
    raw_files = _java_sources(src_dir) if src_dir.is_dir() else []
    aliases = normalize.derive_aliases(src_dir, keys_for_aliases) if raw_files else {}
    norm_result: Optional[dict[str, Any]] = None
    proc_rc: Optional[int] = None
    proc_timed_out = False
    proc_stderr_tail = ""
    reuse_raw = False

    if cached is not None and raw_files:
        norm_result = normalize.normalize_cached(
            cache,
            engine,
            src_dir,
            tool_ids,
            use_cache=use_cache,
            aliases=aliases,
        )
        cached_norm = cached.get("normalize") if isinstance(cached.get("normalize"), dict) else {}
        cached_aliases = cached_norm.get("aliases")
        if cached_aliases is None:
            cached_aliases = {}
        norm_same = cached_aliases == aliases and _norm_signature(cached_norm) == _norm_signature(
            norm_result
        )
        cached_verify = cached.get("verify") if isinstance(cached.get("verify"), dict) else {}
        norm_src = Path(str(norm_result.get("dir") or (src_dir.parent / "src")))
        norm_sources = _java_sources(norm_src) if norm_src.is_dir() else []
        verify_current = bool(
            cached_verify.get("helper") is True
            and cached_verify.get("compiler")
            and isinstance(cached_verify.get("source_clean_ratio"), (int, float))
            and "compilable_files" in cached_verify
            and isinstance(cached.get("source_error_counts"), dict)
        )
        if norm_same and verify_current and int(cached.get("norm_files") or 0) == len(norm_sources):
            result = dict(cached)
            result["cached"] = True
            result["normalize"] = _normalize_summary(norm_result, aliases)
            result["norm_files"] = len(norm_sources)
            result["seconds"] = round(time.monotonic() - started, 3)
            return result
        reuse_raw = True
        proc_rc = cached.get("rc")
        proc_timed_out = bool(cached.get("timed_out"))
        proc_stderr_tail = str(cached.get("stderr_tail") or "")

    if not reuse_raw:
        cmd = engine_command(engine, tools, jar, src_dir)
        if cmd is None:
            return {
                "engine": engine,
                "label": ENGINE_LABELS.get(engine, engine),
                "pipeline": PIPELINE_VERSION,
                "ran": False,
                "cached": False,
                "error": "tool or java runtime missing",
                "files": 0,
                "seconds": round(time.monotonic() - started, 3),
            }

        tag = cache.jar_sha256[:16]
        cache.begin(slot)
        ensure_dir(src_dir)
        progress.event("decompile", f"{engine}: start", sha=tag, engine=engine)
        proc = run(cmd, timeout=ENGINE_TIMEOUTS.get(engine, 1200))
        proc_rc = proc.rc
        proc_timed_out = proc.timed_out
        proc_stderr_tail = proc.brief(300)
        raw_files = _java_sources(src_dir)
        aliases = normalize.derive_aliases(src_dir, keys_for_aliases)
        progress.event(
            "decompile",
            f"{engine}: {len(raw_files)} raw files · {proc.seconds:.0f}s",
            sha=tag,
            engine=engine,
        )

    files = raw_files
    normalize_summary: dict[str, Any] = {}
    verify_result: dict[str, Any] = {"files": 0}
    norm_files: list[Path] = []
    if files:
        if norm_result is None:
            norm_result = normalize.normalize_cached(
                cache,
                engine,
                src_dir,
                tool_ids,
                use_cache=use_cache,
                aliases=aliases,
            )
        normalize_summary = _normalize_summary(norm_result, aliases)
        tag = cache.jar_sha256[:16]
        progress.event(
            "normalize",
            f"{engine}: {norm_result.get('files')} files · "
            f"{norm_result.get('renamed_files', 0)} renamed · "
            f"{norm_result.get('tokens_rewritten', 0)} tokens",
            sha=tag,
            engine=engine,
        )
        norm_src = Path(str(norm_result.get("dir") or (src_dir.parent / "src")))
        norm_files = _java_sources(norm_src)
        if norm_files:
            verify_result = verify.compile_tree(
                norm_src,
                jar,
                classes_dir,
                major=major,
                timeout=1800,
            )

    summary = verify.summarize(verify_result)
    tag = cache.jar_sha256[:16]
    progress.event(
        "verify",
        f"{engine}: {summary.get('clean_files')}/{summary.get('compilable_files')} clean"
        f" · invalid {summary.get('name_invalid_files')}"
        f" · ratio {summary.get('source_clean_ratio')}",
        sha=tag,
        engine=engine,
    )
    result: dict[str, Any] = {
        "engine": engine,
        "label": ENGINE_LABELS.get(engine, engine),
        "pipeline": PIPELINE_VERSION,
        "map_version": normalize.MAP_VERSION,
        "ran": True,
        "cached": False,
        "rc": proc_rc,
        "timed_out": proc_timed_out,
        "files": len(files),
        "norm_files": len(norm_files),
        "normalize": normalize_summary,
        "verify": summary,
        "source_error_files": verify_result.get("source_error_files", []),
        "source_error_counts": verify_result.get("source_error_counts", {}),
        "dependency_error_files": verify_result.get("dependency_error_files", []),
        "by_key": verify_result.get("by_key", {}),
        "samples": verify_result.get("samples", [])[:8],
        "stderr_tail": proc_stderr_tail,
        "seconds": round(time.monotonic() - started, 3),
    }
    if result["source_error_files"]:
        write_json(slot.directory / "source-errors.json", result["source_error_files"])
    write_json(result_path, result)
    cache.commit(
        slot,
        {
            "engine": engine,
            "pipeline": PIPELINE_VERSION,
            "map_version": normalize.MAP_VERSION,
        },
    )
    return result


def _limited_report(
    jar: Path,
    order: list[str],
    cache: StageCache,
    checked: dict[str, Any],
    started: float,
) -> dict[str, Any]:
    """Stage report for a jar rejected by the pre-flight guard.

    Carries the same keys as a normal decompile result with empty engine and
    merge sections, plus ``limited`` and the measured counts. No engine ran
    and no source tree was created.
    """
    return {
        "stage": "decompile",
        "pipeline": PIPELINE_VERSION,
        "map_version": normalize.MAP_VERSION,
        "toolset": paths.TOOLSET_VERSION,
        "jar": str(jar),
        "sha256": cache.jar_sha256,
        "cascade_order": order,
        "engines": [],
        "merged": {"dir": None, "files": 0, "verify": {}, "samples": []},
        "chosen": {engine: 0 for engine in order},
        "best_effort": 0,
        "best_effort_sample": [],
        "jar_classes": checked["class_count"],
        "unresolved_classes": 0,
        "unresolved_sample": [],
        "ok": False,
        "limited": True,
        "note": checked["note"],
        "limits": checked["limits"],
        "tripped": checked["tripped"],
        "class_count": checked["class_count"],
        "entry_count": checked["entry_count"],
        "jar_bytes": checked["jar_bytes"],
        "uncompressed_bytes": checked["uncompressed_bytes"],
        "seconds": round(time.monotonic() - started, 3),
    }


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

    # Pre-flight: reject oversized jars before any thread, engine or output
    # directory exists. The CLI contract is stage JSON with exit 0, so this
    # returns a report rather than raising.
    checked = check_limits(jar)
    if checked["limited"]:
        progress.event(
            "decompile",
            f"limited: {checked['note']}",
            sha=cache.jar_sha256[:16],
        )
        report = _limited_report(jar, order, cache, checked, started)
        write_json(work_dir / "decompile.json", report)
        write_json(work_dir / "chosen.json", {})
        return report

    results: list[dict[str, Any]] = []
    indexes: dict[str, dict[str, Path]] = {}
    error_sets: dict[str, set[str]] = {}
    error_counts: dict[str, dict[str, int]] = {}

    jar_keys = jar_class_keys(jar)
    all_keys: set[str] = set(jar_keys)

    # Engines are independent processes; run them together so wall time is
    # the slowest engine rather than the sum of all four.
    results_by_engine: dict[str, dict[str, Any]] = {}
    workers = max(1, len(order))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(
                _run_engine,
                engine,
                jar,
                major,
                tools,
                cache,
                tool_ids,
                use_cache,
                jar_keys,
            ): engine
            for engine in order
        }
        for future in concurrent.futures.as_completed(futures):
            engine = futures[future]
            results_by_engine[engine] = future.result()

    for engine in order:
        result = results_by_engine[engine]
        results.append(result)
        raw_src = cache.base / ("decompile-" + engine) / "src"
        norm_base = cache.base / ("normalize-" + engine)
        if result.get("ran"):
            map_doc = read_json(norm_base / "map.json", default={}) or {}
            if not isinstance(map_doc, dict):
                map_doc = {}
            indexes[engine] = normalized_index(raw_src, norm_base / "src", map_doc, jar_keys)
            error_sets[engine] = {
                str(item).replace("\\", "/") for item in result.get("source_error_files", [])
            }
            raw_counts = result.get("source_error_counts")
            error_counts[engine] = (
                {str(name).replace("\\", "/"): int(count) for name, count in raw_counts.items()}
                if isinstance(raw_counts, dict)
                else {}
            )
        else:
            indexes[engine] = {}
            error_sets[engine] = set()
            error_counts[engine] = {}

    merged_dir = work_dir / "src"
    reset_dir(merged_dir)
    chosen: dict[str, str] = {}
    chosen_counts: dict[str, int] = {e: 0 for e in order}
    best_effort: dict[str, str] = {}
    unresolved: list[str] = []
    merged_owner: dict[str, str] = {}

    for key in sorted(all_keys):
        picked = False
        for engine in order:
            norm_key = indexes[engine].get(key)
            if not norm_key:
                continue
            if (norm_key + ".java") in error_sets[engine]:
                continue
            owner = merged_owner.get(norm_key)
            if owner is not None and owner != key:
                continue
            src = cache.base / ("normalize-" + engine) / "src" / (norm_key + ".java")
            if not src.is_file():
                continue
            dest = merged_dir / (norm_key + ".java")
            ensure_dir(dest.parent)
            shutil.copy2(src, dest)
            chosen[key] = engine
            chosen_counts[engine] += 1
            merged_owner[norm_key] = key
            picked = True
            break
        if not picked:
            # No engine produced a clean file for this class. Dropping it also
            # removes its symbols from the compilation, which makes every
            # dependent class fail with cascading cannot-find-symbol errors.
            # Keep the least-broken candidate instead and let verification
            # count its own errors honestly.
            best: Optional[tuple[int, int, str, str]] = None
            for position, engine in enumerate(order):
                norm_key = indexes[engine].get(key)
                if not norm_key:
                    continue
                owner = merged_owner.get(norm_key)
                if owner is not None and owner != key:
                    continue
                src = cache.base / ("normalize-" + engine) / "src" / (norm_key + ".java")
                if not src.is_file():
                    continue
                normal = norm_key + ".java"
                score = error_counts.get(engine, {}).get(normal)
                if score is None:
                    score = 1 if normal in error_sets.get(engine, set()) else 0
                candidate = (score, position, engine, norm_key)
                if best is None or candidate < best:
                    best = candidate
            if best is not None:
                _, _, engine, norm_key = best
                src = cache.base / ("normalize-" + engine) / "src" / (norm_key + ".java")
                dest = merged_dir / (norm_key + ".java")
                ensure_dir(dest.parent)
                shutil.copy2(src, dest)
                chosen[key] = engine
                chosen_counts[engine] += 1
                best_effort[key] = engine
                merged_owner[norm_key] = key
                continue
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
    merged_summary = verify.summarize(merged_verify)
    progress.event(
        "merge",
        f"{len(chosen)}/{len(jar_keys)} classes · {len(unresolved)} unresolved · "
        f"{len(best_effort)} best-effort · ratio {merged_summary.get('source_clean_ratio')}",
        sha=cache.jar_sha256[:16],
    )

    report: dict[str, Any] = {
        "stage": "decompile",
        "pipeline": PIPELINE_VERSION,
        "map_version": normalize.MAP_VERSION,
        "toolset": paths.TOOLSET_VERSION,
        "jar": str(jar),
        "sha256": cache.jar_sha256,
        "cascade_order": order,
        "engines": results,
        "merged": {
            "dir": str(merged_dir),
            "files": len(chosen),
            "verify": merged_summary,
            "samples": merged_verify.get("samples", [])[:12],
        },
        "chosen": chosen_counts,
        "best_effort": len(best_effort),
        "best_effort_sample": sorted(best_effort)[:20],
        "jar_classes": len(jar_keys),
        "unresolved_classes": len(unresolved),
        "unresolved_sample": unresolved[:20],
        "seconds": round(time.monotonic() - started, 3),
    }
    write_json(work_dir / "decompile.json", report)
    write_json(work_dir / "chosen.json", chosen)
    return report
