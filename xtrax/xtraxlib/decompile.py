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

import os
import queue
import re
import shutil
import threading
import time
import zipfile
from pathlib import Path
from typing import Any, Optional

from . import normalize, patch, paths, progress, verify, zip as ziputil
from .cache import StageCache
from .util import (
    ensure_dir,
    read_json,
    reset_dir,
    run,
    sha256_json,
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

# Cascade wall-clock budget. ``ENGINE_TIMEOUTS`` cap the engine *subprocess*
# only; ``_run_engine`` then continues into normalize + a 1800s javac verify,
# ``cascade`` joins every engine future, and retry/merged-verify passes add
# further unbounded stages. The outer deadline bounds the parallel engine
# join (and gates the later passes): on expiry engines still running are
# reported ``timed_out``/``deadline_exceeded`` and the cascade returns a
# report built from whatever finished instead of hanging on the slowest
# thread. Override with ``XTRAX_DECOMPILE_DEADLINE_S`` (positive finite,
# else the default; ``cascade(deadline_s=...)`` overrides the env).
DEFAULT_CASCADE_DEADLINE_S = 3600.0
CASCADE_DEADLINE_ENV = "XTRAX_DECOMPILE_DEADLINE_S"


def _resolve_cascade_deadline_s(deadline_s: Optional[float]) -> float:
    """Effective cascade budget: explicit param, else env, else default.
    Bad values (non-numeric, non-positive, non-finite) fall back a step
    rather than disabling the bound. Never raises."""
    candidates: list[Any] = [deadline_s, os.environ.get(CASCADE_DEADLINE_ENV)]
    for raw in candidates:
        if raw is None:
            continue
        try:
            value = float(str(raw).strip()) if isinstance(raw, str) else float(raw)
        except (TypeError, ValueError):
            continue
        if value > 0 and value == value and value not in (float("inf"), float("-inf")):
            return value
    return DEFAULT_CASCADE_DEADLINE_S


def _deadline_engine_result(engine: str, started: float) -> dict[str, Any]:
    """Engine-shaped result for an engine still running at the deadline."""
    return {
        "engine": engine,
        "label": ENGINE_LABELS.get(engine, engine),
        "pipeline": PIPELINE_VERSION,
        "ran": True,
        "cached": False,
        "rc": None,
        "timed_out": True,
        "deadline_exceeded": True,
        "error": "cascade deadline exceeded before engine completed",
        "files": 0,
        "seconds": round(time.monotonic() - started, 3),
    }


# Declared class-file support per pinned engine jar. ``max_major`` is the
# highest class-file major version the engine itself declares handling for;
# versions above it are skipped during routing so the cascade spends no time
# on engines that cannot read the jar's bytecode. Evidence was read from the
# vendored jars (2026-12 refresh; all four are the current upstream releases):
#
# * vineflower 1.12.0 — BytecodeVersion constants end at MAJOR_21 (65);
#   README advertises Java 21+ support.
# * cfr 0.152 — ClassFileVersion ends at JAVA_18 (62); no newer release exists.
# * procyon 0.6.0 — ClassFileReader understands Record/PermittedSubclasses
#   (Java 16/17 attributes); no newer release exists.
# * jadx 1.5.7 — Java input plugin, Java 21 baseline (README targets JDK 25
#   as the runtime; class-file conversion via its bundled d8/dx).
#
# A synthetic probe (major 65-99 on a trivial class) showed all four engines
# still parse unknown version numbers, so these caps are deliberately
# conservative: when *every* requested engine is below the jar's major the
# cascade falls back to running them all rather than declaring zero coverage.
ENGINE_CAPABILITIES: dict[str, dict[str, Any]] = {
    "vineflower": {
        "label": ENGINE_LABELS["vineflower"],
        "max_major": 65,
        "java_release": 21,
        "evidence": "BytecodeVersion ends at MAJOR_21 (65); README: Java 21+ support",
    },
    "cfr": {
        "label": ENGINE_LABELS["cfr"],
        "max_major": 62,
        "java_release": 18,
        "evidence": "ClassFileVersion ends at JAVA_18 (62); latest upstream release",
    },
    "procyon": {
        "label": ENGINE_LABELS["procyon"],
        "max_major": 61,
        "java_release": 17,
        "evidence": "ClassFileReader handles Record/PermittedSubclasses (Java 16/17)",
    },
    "jadx": {
        "label": ENGINE_LABELS["jadx"],
        "max_major": 65,
        "java_release": 21,
        "evidence": (
            "Java input plugin, Java 21 class-file baseline; release targets JDK 25 runtime"
        ),
    },
}


def engine_capability(engine: str) -> Optional[dict[str, Any]]:
    return ENGINE_CAPABILITIES.get(engine)


def supports_major(engine: str, major: Optional[int]) -> bool:
    """True when the engine is unknown or declares support for ``major``."""
    if major is None:
        return True
    cap = ENGINE_CAPABILITIES.get(engine)
    if cap is None:
        return True
    return int(major) <= int(cap["max_major"])


def route_engines(
    order: list[str], major: Optional[int]
) -> tuple[list[str], list[dict[str, Any]], bool]:
    """Split requested engines into runnable and skipped for a jar major.

    Returns ``(active, skips, fallback)``. When every engine is below the
    declared cap, ``fallback`` is true and all requested engines stay active:
    the capability table is a routing hint, not a reason to produce nothing.
    """
    if major is None:
        return list(order), [], False
    active = [engine for engine in order if supports_major(engine, major)]
    skipped = [
        {
            "engine": engine,
            "max_major": int(ENGINE_CAPABILITIES[engine]["max_major"]),
            "jar_major": int(major),
            "reason": "class_major_above_engine_cap",
        }
        for engine in order
        if engine not in active
    ]
    if not active and order:
        return list(order), [], True
    return active, skipped, False


def _skipped_result(engine: str, major: int, started: float) -> dict[str, Any]:
    cap = ENGINE_CAPABILITIES.get(engine, {})
    return {
        "engine": engine,
        "label": ENGINE_LABELS.get(engine, engine),
        "pipeline": PIPELINE_VERSION,
        "ran": False,
        "cached": False,
        "skipped": True,
        "skip_reason": "class_major_above_engine_cap",
        "error": (
            f"skipped: class major {major} exceeds {engine} capability {cap.get('max_major')}"
        ),
        "rc": None,
        "timed_out": False,
        "files": 0,
        "heap_mb": engine_heap_mb(),
        "seconds": round(time.monotonic() - started, 3),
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


FAILURE_REASONS: tuple[str, ...] = (
    "unsupported_class_version",
    "out_of_memory",
    "verify_error",
    "timeout",
    "engine_crash",
    "no_classes",
    "not_emitted",
    "unknown",
)
MAX_FAILURE_ENTRIES = 200
DIAGNOSTIC_TAIL = 4000

_UNSUPPORTED_RE = re.compile(
    r"unsupported class file major version|unsupported class version|"
    r"unsupported version of class file|class file version .* not supported",
    re.IGNORECASE,
)
_OOM_RE = re.compile(
    r"outofmemoryerror|java\.lang\.outofmemoryerror|java heap space|cannot allocate memory",
    re.IGNORECASE,
)
_VERIFY_RE = re.compile(r"verifyerror|verification failed|bytecode verification", re.IGNORECASE)
_TIMEOUT_RE = re.compile(r"\[timeout after \d+s\]|timed out", re.IGNORECASE)

_REASON_PRIORITY = {
    "unsupported_class_version": 0,
    "out_of_memory": 1,
    "verify_error": 2,
    "timeout": 3,
    "engine_crash": 4,
    "no_classes": 5,
    "not_emitted": 6,
    "unknown": 7,
}

# Per-engine JVM heap for every decompiler launch. Read from the environment
# on every call; XTRAX_ENGINE_HEAP_MB is a positive integer number of
# mebibytes (default 2048 == the historic -Xmx2g). A bad value falls back to
# the default so a typo cannot starve an engine. The value is part of the
# per-engine cache key, so changing it reruns the engine instead of reusing
# output produced under a different heap.
DEFAULT_HEAP_MB = 2048
ENGINE_HEAP_ENV = "XTRAX_ENGINE_HEAP_MB"

# Per-engine whole-jar runs can silently drop classes (rc=0, no file for the
# class) while the same engine over a jar holding only those classes emits
# them: the failure is context, not the class. A bounded subset retry gives
# every engine one isolated pass over the unresolved classes before they are
# reported. Caps keep a pathological jar from multiplying engine wall time.
RETRY_MAX_CLASSES = 500
RETRY_ENGINE_TIMEOUT_CAP = 600
RETRY_VERIFY_TIMEOUT = 600

# Second-chance pass for classes still unresolved after the subset retry: a
# whole-jar or subset run can silently drop a class (rc=0, no file) while
# the same engines emit it from a one-class jar. Bounded so a pathological
# jar cannot multiply engine launches without limit: at most 64 class
# attempts, 120s per engine launch, no verify tree (a one-class sourceset
# cannot resolve its own dependencies, so correctness is left to the merged
# verify). Recovered sources land as best-effort candidates.
RETRY_PER_CLASS_MAX = 64
RETRY_PER_CLASS_TIMEOUT = 120
RETRY_PER_CLASS_ENGINES = ("vineflower", "cfr")


def _retry_candidate(current: tuple[Any, ...], candidate: tuple[Any, ...]) -> tuple[Any, ...]:
    """Better failure attribution: lower reason priority, then lower position."""
    return candidate if candidate[:2] < current[:2] else current


def classify_failure(
    engine: str,
    emitted: bool = False,
    exit_code: Optional[int] = None,
    timed_out: bool = False,
    output_text: str = "",
    class_major: Optional[int] = None,
) -> Optional[str]:
    """Classify why one engine failed to produce one class.

    Returns None when ``emitted`` is true (the class is not a failure).
    Otherwise returns one of FAILURE_REASONS from observed diagnostics only:
    no engine capability tables are assumed. ``engine`` and ``class_major``
    are accepted for callers/logging; the classifier relies on real output.
    """
    del engine, class_major
    if emitted:
        return None
    text = output_text or ""
    if _UNSUPPORTED_RE.search(text):
        return "unsupported_class_version"
    if _OOM_RE.search(text):
        return "out_of_memory"
    if _VERIFY_RE.search(text):
        return "verify_error"
    if timed_out or _TIMEOUT_RE.search(text):
        return "timeout"
    if exit_code not in (None, 0):
        return "engine_crash"
    return "not_emitted"


def _engine_output_text(result: dict[str, Any]) -> str:
    parts: list[str] = []
    for key in ("output_tail", "stderr_tail", "stdout_tail", "error"):
        value = result.get(key)
        if isinstance(value, str) and value:
            parts.append(value)
    return "\n".join(parts)


def _diagnostic_text(result: dict[str, Any]) -> str:
    """Engine output worth classifying on: the END of the run, not its head.

    ``output_tail`` is written as a trailing slice, but older cached results
    stored only the first bytes; either way the tail end is where a final
    exception or exit summary lives, so classification reads the last
    DIAGNOSTIC_TAIL characters of the combined text.
    """
    text = _engine_output_text(result).strip()
    return text[-DIAGNOSTIC_TAIL:] if len(text) > DIAGNOSTIC_TAIL else text


def _engine_diag(result: dict[str, Any], jar_classes: int) -> dict[str, Any]:
    return {
        "engine": str(result.get("engine") or ""),
        "rc": result.get("rc"),
        "timed_out": bool(result.get("timed_out")),
        "output": _diagnostic_text(result),
        "files": int(result.get("files") or 0),
        "ran": bool(result.get("ran")),
        "jar_classes": jar_classes,
    }


def _detail_for(reason: str, diag: dict[str, Any], result: dict[str, Any]) -> str:
    output = diag["output"].strip()
    if output:
        text = " ".join(output.split())
        return text[-300:]
    error = result.get("error")
    if isinstance(error, str) and error:
        return error[:300]
    if result.get("timed_out"):
        return f"{diag['engine']} timed out"
    return f"rc={diag['rc']} files={diag['files']} ({reason})"


def _collect_failures(
    unresolved: list[str],
    order: list[str],
    results_by_engine: dict[str, dict[str, Any]],
    jar_classes: int,
    extra_results: Optional[dict[str, dict[str, Any]]] = None,
) -> tuple[dict[str, int], list[dict[str, Any]], int]:
    reasons: dict[str, int] = {}
    failures: list[dict[str, Any]] = []
    total = 0
    diags = {
        engine: _engine_diag(results_by_engine.get(engine, {}), jar_classes) for engine in order
    }
    if extra_results:
        for engine, result in extra_results.items():
            if engine in diags or result.get("ran"):
                diags[engine] = _engine_diag(result, jar_classes)
    attempt_order = list(order) + [
        engine for engine in (extra_results or {}) if engine not in order
    ]
    for key in unresolved:
        best: Optional[tuple[int, int, str, str, str]] = None
        for position, engine in enumerate(attempt_order):
            diag = diags.get(engine)
            if diag is None:
                continue
            result = results_by_engine.get(engine) or (extra_results or {}).get(engine, {})
            if result.get("skipped") and not (extra_results or {}).get(engine, {}).get("ran"):
                # Routed out by the capability table before launch; it is not
                # a failure of this engine, so attribute the class elsewhere.
                continue
            if not diag["ran"]:
                # Engine never launched (missing tool/runtime): it still did
                # not emit the class, but a launched engine's diagnostic is
                # more informative and wins on priority below.
                reason = "not_emitted"
            else:
                reason = (
                    classify_failure(
                        engine,
                        emitted=False,
                        exit_code=diag["rc"],
                        timed_out=diag["timed_out"],
                        output_text=diag["output"],
                    )
                    or "unknown"
                )
                if reason == "not_emitted" and diag["files"] == 0 and jar_classes > 0:
                    reason = "no_classes"
            candidate = (
                _REASON_PRIORITY.get(reason, 99),
                position,
                engine,
                reason,
                _detail_for(reason, diag, result),
            )
            if best is None:
                best = candidate
            else:
                best = _retry_candidate(best, candidate)
        if best is None:
            continue
        _, _, engine, reason, detail = best
        reasons[reason] = reasons.get(reason, 0) + 1
        total += 1
        if len(failures) < MAX_FAILURE_ENTRIES:
            failures.append(
                {
                    "class": key,
                    "engine": engine,
                    "reason": reason,
                    "detail": detail,
                }
            )
    return dict(sorted(reasons.items())), failures, max(0, total - len(failures))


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


def engine_heap_mb() -> int:
    """Per-engine JVM heap in mebibytes (XTRAX_ENGINE_HEAP_MB, default 2048)."""
    return _env_limit(ENGINE_HEAP_ENV, DEFAULT_HEAP_MB)


def engine_command(engine: str, tools: dict, jar: Path, out_dir: Path) -> Optional[list[str]]:
    java_tool = tools.get("java")
    if not java_tool or not java_tool.available:
        return None
    java = str(java_tool.path)
    tool = tools.get(engine)
    if not tool or not tool.available:
        return None
    heap = f"-Xmx{engine_heap_mb()}m"
    if engine == "vineflower":
        return [
            java,
            heap,
            "-jar",
            str(tool.path),
            "--silent",
            str(jar),
            str(out_dir),
        ]
    if engine == "cfr":
        return [
            java,
            heap,
            "-jar",
            str(tool.path),
            str(jar),
            "--outputdir",
            str(out_dir),
            "--silent",
            "true",
        ]
    if engine == "procyon":
        return [java, heap, "-jar", str(tool.path), str(jar), "-o", str(out_dir)]
    if engine == "jadx":
        return [
            java,
            heap,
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


# Windows-illegal filename characters. A JVM internal name / zip entry name
# may legally contain these (e.g. ``*cerium/Foo`` from an obfuscator), but no
# Windows path can, so engines that mirror entry paths to disk die on the
# first such entry (Vineflower ``DirectoryResultSaver`` raises
# ``InvalidPathException``). The fix is a sanitized copy of the jar: entry
# names and every class-name-bearing constant-pool Utf8 rewritten with each
# illegal char replaced by ``_`` (deterministic, length-preserving for ASCII).
# Only CP_String (string data) payloads are left untouched; see
# ``_rewrite_class_names``.
WINDOWS_ILLEGAL_RE = re.compile(r'[<>:"|?*\x00-\x1f]')


def sanitize_class_key(key: str) -> str:
    """Replace every Windows-illegal filename char in ``key`` with ``_``."""
    return WINDOWS_ILLEGAL_RE.sub("_", key)


def build_name_sanitization(keys: Any) -> dict[str, str]:
    """Map jar class key -> sanitized key, only for keys that change."""
    out: dict[str, str] = {}
    for key in sorted(keys):
        sanitized = sanitize_class_key(key)
        if sanitized != key:
            out[key] = sanitized
    return out


# Short alias kept alongside the descriptive name above.
name_sanitization_map = build_name_sanitization


def _sanitization_hash(sanitization: dict[str, str]) -> str:
    return sha256_json(sorted(sanitization.items()))


def _reverse_sanitization(sanitization: Optional[dict[str, str]]) -> dict[str, str]:
    """Sanitized key -> original key (first original wins on collisions)."""
    out: dict[str, str] = {}
    for original, sanitized in sorted((sanitization or {}).items()):
        out.setdefault(sanitized, original)
    return out


def _translate_sanitized_key(
    candidate: str, jar_keys: set[str], reverse: dict[str, str]
) -> Optional[str]:
    """Resolve ``candidate`` to a jar key: exact match first, then sanitized."""
    if candidate in jar_keys:
        return candidate
    original = reverse.get(candidate)
    if original is not None and original in jar_keys:
        return original
    return None


def _sanitized_keys(keys: Any, sanitization: dict[str, str]) -> set[str]:
    return {sanitization.get(key, key) for key in keys}


def _rewrite_class_names(data: bytes, sanitization: dict[str, str]) -> tuple[bytes, int]:
    """Rewrite class-name Utf8s in one class file to their sanitized names.

    Substring-replaces every original internal name with its sanitized form
    in all CONSTANT_Utf8 entries except pure CP_String payloads (string
    data is left alone and counted in the returned ``untouched`` tally).
    Utf8s that are also referenced as a Class name or a member/method-type
    descriptor are always rewritten, even if a CP_String shares the index.
    Returns ``(bytes, sanitized_strings_untouched)``. Unparseable classes
    fall back to a length-preserving raw-byte replace of the encoded names.
    """
    if not sanitization:
        return data, 0
    replacements = sorted(sanitization.items(), key=lambda item: (-len(item[0]), item[0]))
    try:
        parsed = patch._parse_class(data)
    except Exception:
        out = data
        for old, new in replacements:
            old_bytes = patch._encode_mutf8(old)
            new_bytes = patch._encode_mutf8(new)
            if len(old_bytes) == len(new_bytes):
                out = out.replace(old_bytes, new_bytes)
        return out, 0

    pool = parsed.pool
    string_indices = {
        entry[1] for entry in pool if entry is not None and entry[0] == patch.CP_STRING
    }
    class_utf8_indices: set[int] = set()
    for cp_index in (parsed.this_class, parsed.super_class, *parsed.interfaces):
        entry = pool[cp_index] if 0 < cp_index < len(pool) else None
        if entry is not None and entry[0] == patch.CP_CLASS:
            class_utf8_indices.add(int(entry[1]))
    descriptor_utf8_indices: set[int] = set()
    for entry in pool:
        if entry is None:
            continue
        if entry[0] == patch.CP_CLASS:
            class_utf8_indices.add(int(entry[1]))
        elif entry[0] == patch.CP_METHOD_TYPE:
            descriptor_utf8_indices.add(int(entry[1]))
    for member in (*parsed.fields, *parsed.methods):
        descriptor_utf8_indices.add(member.desc_index)
    protected = string_indices - class_utf8_indices - descriptor_utf8_indices

    untouched = 0
    changed = False
    for index, entry in enumerate(pool):
        if index == 0 or entry is None or entry[0] != patch.CP_UTF8:
            continue
        try:
            text = patch._decode_mutf8(entry[1])
        except ValueError:
            continue
        if index in protected:
            if any(old in text for old, _ in replacements):
                untouched += 1
            continue
        new_text = text
        for old, new in replacements:
            new_text = new_text.replace(old, new)
        if new_text != text:
            encoded = patch._encode_mutf8(new_text)
            if len(encoded) > 0xFFFF:
                continue
            pool[index] = (patch.CP_UTF8, encoded)
            changed = True
    if not changed:
        return data, untouched
    return patch._write_class(parsed), untouched


def _sanitized_entry_name(entry_name: str, sanitization: dict[str, str]) -> str:
    """Sanitized zip entry name for a ``.class`` entry (MR prefix preserved)."""
    name = entry_name.replace("\\", "/")
    if not name.endswith(".class"):
        return entry_name
    parts = ziputil.multi_release_parts(name)
    if parts is not None:
        version, inner_path = parts
        prefix = f"META-INF/versions/{version}/"
        inner = inner_path[: -len(".class")]
    else:
        prefix = ""
        inner = name[: -len(".class")]
    return f"{prefix}{sanitization.get(inner) or sanitize_class_key(inner)}.class"


def write_sanitized_jar(jar: Path, sanitization: dict[str, str], dest: Path) -> tuple[Path, int]:
    """Write a copy of ``jar`` with sanitized ``.class`` entry/internal names.

    Non-class entries are copied unchanged. Returns ``(dest,
    sanitized_strings_untouched)`` where the count is the number of
    CP_String-only Utf8 entries left containing an original name.
    """
    dest = Path(dest)
    ensure_dir(dest.parent)
    tmp = dest.with_name(dest.name + ".tmp")
    untouched = 0
    try:
        with zipfile.ZipFile(jar) as zin, zipfile.ZipFile(tmp, "w") as zout:
            for info in zin.infolist():
                new_name = (
                    _sanitized_entry_name(info.filename, sanitization)
                    if info.filename.endswith(".class") and not info.is_dir()
                    else info.filename
                )
                zi = zipfile.ZipInfo(new_name, date_time=info.date_time)
                zi.compress_type = (
                    info.compress_type
                    if info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    else zipfile.ZIP_DEFLATED
                )
                zi.external_attr = info.external_attr
                zi.internal_attr = info.internal_attr
                zi.create_system = info.create_system
                zi.comment = info.comment
                zi.extra = info.extra
                if info.is_dir():
                    zout.writestr(zi, b"")
                    continue
                data = zin.read(info)
                if new_name.endswith(".class"):
                    data, skipped = _rewrite_class_names(data, sanitization)
                    untouched += skipped
                zout.writestr(zi, data)
        os.replace(tmp, dest)
    finally:
        if tmp.exists():
            tmp.unlink()
    return dest, untouched


def map_to_jar(
    index: dict[str, Path],
    jar_keys: set[str],
    sanitization: Optional[dict[str, str]] = None,
) -> dict[str, Path]:
    """Keep engine files that correspond to a class in the input jar.

    An exact binary-name match wins. Engines that emit an inner class as its
    own file are folded onto the outer class only when the outer class exists
    and the exact name does not. Files for classes that are not in the jar
    (jadx decompiles shaded jars found under META-INF/jars) are dropped.
    """
    reverse = _reverse_sanitization(sanitization)
    mapped: dict[str, Path] = {}
    for key, path in index.items():
        resolved = _translate_sanitized_key(key, jar_keys, reverse)
        if resolved is not None:
            mapped[resolved] = path
            continue
        folded = fold_inner_key(key)
        if folded != key:
            resolved_folded = _translate_sanitized_key(folded, jar_keys, reverse)
            if resolved_folded is not None and resolved_folded not in mapped:
                mapped[resolved_folded] = path
    return mapped


def jar_class_keys(jar: Path) -> set[str]:
    """Class keys that exist in the input jar itself.

    jadx also decompiles classes from archives nested inside the input
    (shaded jars under META-INF/jars); those are not part of this jar's
    class set and are filtered out of the merge.
    """
    with zipfile.ZipFile(jar) as zf:
        infos = zf.infolist()
        plan = ziputil.plan_classes(infos, zf=zf)
        return {base[: -len(".class")] for _, base in plan.effective if base.endswith(".class")}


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


def jar_raw_index(
    raw_src: Path,
    jar_keys: set[str],
    sanitization: Optional[dict[str, str]] = None,
) -> dict[str, str]:
    """Map jar class key -> raw engine class key.

    Exact keys win (vineflower/cfr/procyon emit jar keys as paths). jadx
    renames paths and records the original key in a ``loaded from`` comment.
    An inner-class file with no jar entry folds onto its outer class. When a
    sanitization map is active, engine keys are sanitized names and are
    translated back to the original jar keys (exact key first, then the
    sanitized fallback).
    """
    reverse = _reverse_sanitization(sanitization)
    out: dict[str, str] = {}
    for raw_key, path in index_sources(raw_src).items():
        orig = loaded_from_key(path) or raw_key
        resolved = _translate_sanitized_key(orig, jar_keys, reverse)
        if resolved is not None:
            out.setdefault(resolved, raw_key)
            continue
        folded = fold_inner_key(orig)
        if folded != orig:
            resolved_folded = _translate_sanitized_key(folded, jar_keys, reverse)
            if resolved_folded is not None:
                out.setdefault(resolved_folded, raw_key)
    return out


def normalized_index(
    raw_src: Path,
    norm_src: Path,
    map_doc: dict[str, Any],
    jar_keys: set[str],
    sanitization: Optional[dict[str, str]] = None,
) -> dict[str, str]:
    """Map jar class key -> normalized class key (slash path, no .java)."""
    class_keys = map_doc.get("class_keys")
    if not isinstance(class_keys, dict):
        class_keys = {}
    out: dict[str, str] = {}
    for jar_key, raw_key in jar_raw_index(raw_src, jar_keys, sanitization).items():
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
    sanitization: Optional[dict[str, str]] = None,
    sanitized_jar: Optional[Path] = None,
    sanitized_strings_untouched: int = 0,
    generation: Optional[str] = None,
) -> dict[str, Any]:
    started = time.monotonic()
    stage = "decompile-" + engine
    # Name sanitization: when the map is non-empty the engine runs over a
    # sanitized copy (entry names + internal names rewritten), never the
    # original. Cascade builds that copy once and passes it in; a direct
    # caller gets the same treatment built here. When the map is empty every
    # path below is exactly the pre-sanitization one.
    active_sanitization = sanitization
    effective_jar = Path(sanitized_jar) if sanitized_jar is not None else jar
    strings_untouched = sanitized_strings_untouched
    if active_sanitization is None:
        try:
            probe_keys = jar_keys if jar_keys is not None else jar_class_keys(jar)
        except Exception:
            probe_keys = set()
        active_sanitization = build_name_sanitization(probe_keys)
    if active_sanitization and sanitized_jar is None:
        base = getattr(cache, "base", None)
        if base is not None:
            try:
                effective_jar, strings_untouched = write_sanitized_jar(
                    jar, active_sanitization, Path(base) / f"sanitized-{engine}.jar"
                )
            except Exception:
                effective_jar = jar
    params = {
        "engine": engine,
        "jar_sha": cache.jar_sha256,
        "pipeline": PIPELINE_VERSION,
        "map_version": normalize.MAP_VERSION,
        "heap_mb": engine_heap_mb(),
    }
    if active_sanitization:
        # A different sanitization map must never reuse a stale engine cache.
        params["name_sanitization_sha256"] = _sanitization_hash(active_sanitization)
    key = cache.key(stage, params, tool_ids)
    live_slot = cache.open(stage, key)
    # Audit XT-09: with a generation, raw engine output lands in a private
    # staging slot; it is published to live_slot on completion. A worker
    # abandoned at the cascade deadline never touches the live tree.
    work_slot = cache.staging(live_slot, generation) if generation else live_slot
    slot = work_slot
    src_dir = slot.directory / "src"
    classes_dir = slot.directory / "classes"
    result_path = slot.directory / "result.json"

    cached: Optional[dict[str, Any]] = None
    # Cache hits are read from the LIVE slot (staging is write-only).
    live_result_path = live_slot.directory / "result.json"
    live_src_dir = live_slot.directory / "src"
    if use_cache and live_slot.hit and live_result_path.is_file() and live_src_dir.is_dir():
        loaded = read_json(live_result_path, default=None)
        if (
            isinstance(loaded, dict)
            and loaded.get("engine") == engine
            and int(loaded.get("pipeline") or 0) == PIPELINE_VERSION
            and loaded.get("ran")
        ):
            cached = loaded

    keys_for_aliases = jar_keys if jar_keys is not None else jar_class_keys(jar)
    if active_sanitization:
        # jadx ``loaded from`` headers now name sanitized entries.
        keys_for_aliases = _sanitized_keys(keys_for_aliases, active_sanitization)
    raw_files = _java_sources(src_dir) if src_dir.is_dir() else []
    aliases = normalize.derive_aliases(src_dir, keys_for_aliases) if raw_files else {}
    norm_result: Optional[dict[str, Any]] = None
    proc_rc: Optional[int] = None
    proc_timed_out = False
    proc_stderr_tail = ""
    proc_output_tail = ""
    reuse_raw = False

    # On a cache hit the raw tree lives in the live slot; point reads there.
    if cached is not None:
        src_dir = live_src_dir
        raw_files = _java_sources(src_dir)
        aliases = normalize.derive_aliases(src_dir, keys_for_aliases) if raw_files else {}
    if cached is not None and raw_files:
        norm_result = normalize.normalize_cached(
            cache,
            engine,
            src_dir,
            tool_ids,
            use_cache=use_cache,
            aliases=aliases,
            generation=generation,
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
            if active_sanitization and "name_sanitization" not in result:
                result["name_sanitization"] = dict(active_sanitization)
                result["sanitized_strings_untouched"] = strings_untouched
            result["normalize"] = _normalize_summary(norm_result, aliases)
            result["norm_files"] = len(norm_sources)
            result["seconds"] = round(time.monotonic() - started, 3)
            return result
        reuse_raw = True
        proc_rc = cached.get("rc")
        proc_timed_out = bool(cached.get("timed_out"))
        proc_stderr_tail = str(cached.get("stderr_tail") or "")
        proc_output_tail = str(cached.get("output_tail") or proc_stderr_tail)

    if not reuse_raw:
        cmd = engine_command(engine, tools, effective_jar, src_dir)
        if cmd is None:
            return {
                "engine": engine,
                "label": ENGINE_LABELS.get(engine, engine),
                "pipeline": PIPELINE_VERSION,
                "ran": False,
                "cached": False,
                "error": "tool or java runtime missing",
                "rc": None,
                "timed_out": False,
                "files": 0,
                "heap_mb": engine_heap_mb(),
                **(
                    {
                        "name_sanitization": dict(active_sanitization),
                        "sanitized_strings_untouched": strings_untouched,
                    }
                    if active_sanitization
                    else {}
                ),
                "seconds": round(time.monotonic() - started, 3),
            }

        tag = cache.jar_sha256[:16]
        cache.begin(slot)
        ensure_dir(src_dir)
        progress.event("decompile", f"{engine}: start", sha=tag, engine=engine)
        proc = run(cmd, timeout=ENGINE_TIMEOUTS.get(engine, 1200))
        proc_rc = proc.rc
        proc_timed_out = proc.timed_out
        # Tails, not heads: ``brief`` returns the first bytes, which hid the
        # exit summary behind hundreds of repeated warnings.
        proc_stderr_tail = (proc.stderr or "")[-DIAGNOSTIC_TAIL:]
        combined = "\n".join(part for part in (proc.stderr, proc.stdout) if part)
        proc_output_tail = combined[-DIAGNOSTIC_TAIL:]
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
                generation=generation,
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
                effective_jar,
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
        "output_tail": proc_output_tail,
        "heap_mb": engine_heap_mb(),
        "seconds": round(time.monotonic() - started, 3),
    }
    if active_sanitization:
        result["name_sanitization"] = dict(active_sanitization)
        result["sanitized_strings_untouched"] = strings_untouched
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
    if generation:
        # Audit XT-09: publish the completed staging tree atomically. If the
        # caller already gave up (deadline), this worker's return value is
        # discarded by the cascade — but the publish only happens here, on
        # completion, never mid-write.
        cache.publish(slot, live_slot)
    return result


def _subset_jar(jar: Path, keys: list[str], dest: Path) -> Path:
    """Jar holding only ``keys`` class entries, copied byte-for-byte."""
    ensure_dir(dest.parent)
    with zipfile.ZipFile(jar) as src, zipfile.ZipFile(dest, "w") as out:
        for key in keys:
            info = src.getinfo(key + ".class")
            out.writestr(info, src.read(info.filename))
    return dest


def _retry_pass(
    jar: Path,
    major: Optional[int],
    tools: dict,
    work_dir: Path,
    unresolved: list[str],
    order: list[str],
    sanitization: Optional[dict[str, str]] = None,
    sanitized_jar: Optional[Path] = None,
) -> tuple[list[str], dict[str, int], dict[str, str], dict[str, dict[str, Any]], int]:
    """Isolated-subset retry for classes no whole-jar engine emitted.

    Runs each engine in cascade order over a jar containing only the
    unresolved classes. A class is recovered only when its normalized retry
    source is present and outside the retry tree's own source-error set;
    the file is copied into the merged tree under its normalized key.
    Returns ``(still_unresolved, recovered_counts, retry_chosen, retries,
    total_recovered)``. ``retries`` carries one engine-shaped result per
    engine that ran, for failure attribution.
    """
    if not unresolved or len(unresolved) > RETRY_MAX_CLASSES:
        return list(unresolved), {engine: 0 for engine in order}, {}, {}, 0
    remaining = list(unresolved)
    counts: dict[str, int] = {engine: 0 for engine in order}
    retry_chosen: dict[str, str] = {}
    retries: dict[str, dict[str, Any]] = {}
    total = 0
    retry_root = work_dir / "retry"
    merged_dir = work_dir / "src"
    san = sanitization or {}
    subset_source = Path(sanitized_jar) if sanitized_jar is not None else jar
    subset_keys = (
        [san.get(key, key) for key in remaining] if sanitized_jar is not None else list(remaining)
    )
    subset = _subset_jar(subset_source, subset_keys, retry_root / "subset.jar")
    reverse = _reverse_sanitization(san)

    for engine in order:
        if not remaining:
            break
        cmd = engine_command(engine, tools, subset, retry_root / engine / "src")
        if cmd is None:
            continue
        started = time.monotonic()
        tag = f"{engine}-retry"
        progress.event("decompile", f"{tag}: start ({len(remaining)} classes)", engine=engine)
        try:
            proc = run(
                cmd, timeout=min(ENGINE_TIMEOUTS.get(engine, 1200), RETRY_ENGINE_TIMEOUT_CAP)
            )
        except Exception as exc:  # failure stays a failure, never aborts the cascade
            retries[engine] = {
                "engine": engine,
                "label": ENGINE_LABELS.get(engine, engine),
                "ran": True,
                "rc": None,
                "timed_out": False,
                "files": 0,
                "heap_mb": engine_heap_mb(),
                "output_tail": f"{type(exc).__name__}: {exc}"[-DIAGNOSTIC_TAIL:],
                "error": f"{type(exc).__name__}: {exc}",
                "seconds": round(time.monotonic() - started, 3),
            }
            continue
        combined = "\n".join(part for part in (proc.stderr, proc.stdout) if part)
        src_dir = retry_root / engine / "src"
        raw_files = _java_sources(src_dir)
        result: dict[str, Any] = {
            "engine": engine,
            "label": ENGINE_LABELS.get(engine, engine),
            "ran": True,
            "rc": proc.rc,
            "timed_out": proc.timed_out,
            "files": len(raw_files),
            "output_tail": combined[-DIAGNOSTIC_TAIL:],
            "stderr_tail": (proc.stderr or "")[-DIAGNOSTIC_TAIL:],
            "heap_mb": engine_heap_mb(),
            "seconds": round(time.monotonic() - started, 3),
        }
        retries[engine] = result
        if not raw_files:
            continue
        try:
            aliases = normalize.derive_aliases(src_dir, _sanitized_keys(set(remaining), san))
            norm_result = normalize.normalize_cached(
                _RetryCache(work_dir),
                engine,
                src_dir,
                {},
                use_cache=False,
                aliases=aliases,
            )
            norm_src = Path(str(norm_result.get("dir") or (src_dir.parent / "src")))
            norm_files = _java_sources(norm_src)
            if not norm_files:
                continue
            verify_result = verify.compile_tree(
                norm_src,
                subset_source,
                retry_root / engine / "classes",
                major=major,
                timeout=RETRY_VERIFY_TIMEOUT,
            )
        except Exception as exc:
            result["output_tail"] = (combined + f"\n{type(exc).__name__}: {exc}")[-DIAGNOSTIC_TAIL:]
            continue
        bad = {str(item).replace("\\", "/") for item in verify_result.get("source_error_files", [])}
        raw_counts = verify_result.get("source_error_counts")
        bad_counts = (
            {str(k).replace("\\", "/"): int(v) for k, v in raw_counts.items()}
            if isinstance(raw_counts, dict)
            else {}
        )
        index = {class_key(path, norm_src): path for path in norm_files}
        # Norm paths can differ from jar keys once renamed; fold inner names
        # onto their outer jar class exactly as the main merge does.
        by_key: dict[str, str] = {}
        remaining_set = set(remaining)
        for raw_key in index:
            resolved = _translate_sanitized_key(raw_key, remaining_set, reverse)
            if resolved is not None and resolved not in by_key:
                by_key[resolved] = raw_key
                continue
            folded = fold_inner_key(raw_key)
            if folded != raw_key:
                resolved_folded = _translate_sanitized_key(folded, remaining_set, reverse)
                if resolved_folded is not None:
                    by_key.setdefault(resolved_folded, raw_key)
        still: list[str] = []
        for key in remaining:
            norm_key = by_key.get(key)
            if norm_key is None or (norm_key + ".java") in bad:
                still.append(key)
                continue
            src = index[norm_key]
            if not src.is_file():
                still.append(key)
                continue
            dest = merged_dir / (norm_key + ".java")
            if dest.exists():
                still.append(key)
                continue
            ensure_dir(dest.parent)
            shutil.copy2(src, dest)
            counts[engine] = counts.get(engine, 0) + 1
            retry_chosen[key] = engine
            total += 1
        attempted = len(remaining)
        recovered = attempted - len(still)
        result["files"] = len(raw_files)
        result["recovered"] = recovered
        result["source_error_files"] = sorted(bad)
        result["source_error_counts"] = bad_counts
        remaining = still
        progress.event(
            "decompile",
            f"{tag}: recovered {recovered}/{attempted} · {result['seconds']:.0f}s",
            engine=engine,
        )
    return remaining, counts, retry_chosen, retries, total


def _per_class_retry_pass(
    jar: Path,
    tools: dict,
    work_dir: Path,
    unresolved: list[str],
    retry_chosen: dict[str, str],
    merged_dir: Path,
    merged_owner: dict[str, str],
    sanitization: Optional[dict[str, str]] = None,
    sanitized_jar: Optional[Path] = None,
) -> tuple[list[str], list[str], int]:
    """Per-class isolation retry for classes still unresolved after ``_retry_pass``.

    For up to ``RETRY_PER_CLASS_MAX`` unresolved classes (in sorted order),
    build a one-class jar and run vineflower then cfr (only engines in
    ``RETRY_PER_CLASS_ENGINES``). A recovered file is normalized through the
    same ``_RetryCache`` path as the subset retry and copied into the merged
    tree under its normalized key; the caller records it as best-effort
    because a one-class tree cannot be verified standalone. Returns
    ``(still_unresolved, retry_used, attempts)``.
    """
    retry_used: list[str] = []
    attempts = 0
    remaining = list(unresolved)
    if not remaining:
        return remaining, retry_used, attempts
    engines = [e for e in RETRY_PER_CLASS_ENGINES]
    root = work_dir / "retry-per-class"
    merged_dir.mkdir(parents=True, exist_ok=True)
    san = sanitization or {}
    reverse = _reverse_sanitization(san)
    single_source = Path(sanitized_jar) if sanitized_jar is not None else jar
    for key in list(remaining):
        if attempts >= RETRY_PER_CLASS_MAX:
            break
        attempts += 1
        san_key = san.get(key, key) if sanitized_jar is not None else key
        safe = WINDOWS_ILLEGAL_RE.sub("_", key).replace("/", "_").replace("$", "_dollar_")
        try:
            single = _subset_jar(single_source, [san_key], root / safe / "single.jar")
        except Exception:
            continue
        recovered = False
        for engine in engines:
            if recovered:
                break
            cmd = engine_command(engine, tools, single, root / safe / engine / "src")
            if cmd is None:
                continue
            try:
                run(cmd, timeout=RETRY_PER_CLASS_TIMEOUT)
            except Exception:
                continue
            src_dir = root / safe / engine / "src"
            raw_files = _java_sources(src_dir)
            if not raw_files:
                continue
            try:
                aliases = normalize.derive_aliases(src_dir, {san_key})
                norm_result = normalize.normalize_cached(
                    _RetryCache(work_dir),
                    engine,
                    src_dir,
                    {},
                    use_cache=False,
                    aliases=aliases,
                )
                norm_src = Path(str(norm_result.get("dir") or (src_dir.parent / "src")))
            except Exception:
                continue
            index = {class_key(p, norm_src): p for p in _java_sources(norm_src)}
            norm_key: Optional[str] = None
            if san_key in index:
                norm_key = san_key
            elif key in index:
                norm_key = key
            else:
                folded_variants = {fold_inner_key(key), fold_inner_key(san_key)}
                for candidate in index:
                    cand_folded = fold_inner_key(candidate)
                    if (
                        cand_folded in folded_variants
                        or _translate_sanitized_key(cand_folded, {key}, reverse) == key
                        or _translate_sanitized_key(candidate, {key}, reverse) == key
                    ):
                        norm_key = candidate
                        break
            if norm_key is None:
                continue
            src = index[norm_key]
            if not src.is_file():
                continue
            dest = merged_dir / (norm_key + ".java")
            if dest.exists():
                continue
            owner = merged_owner.get(norm_key)
            if owner is not None and owner != key:
                continue
            ensure_dir(dest.parent)
            shutil.copy2(src, dest)
            merged_owner[norm_key] = key
            retry_chosen[key] = engine
            retry_used.append(key)
            recovered = True
        if recovered:
            remaining.remove(key)
    return remaining, retry_used, attempts


class _RetryCache:
    """StageCache-shaped stand-in rooted under the run's retry directory.

    ``normalize.normalize_cached`` calls key/open/begin/commit and reads
    ``slot.hit``/``slot.directory``; answering those with a fresh directory
    per call keeps retry normalization out of the shared stage cache.
    """

    def __init__(self, work_dir: Path) -> None:
        self.base = work_dir / "retry-normalize"

    def key(self, stage: str, params: dict[str, Any], tool_ids: dict[str, str]) -> str:
        return "retry"

    def open(self, stage: str, key: str) -> Any:
        from .cache import CacheSlot

        return CacheSlot(stage=stage, directory=self.base / stage, key=key, hit=False)

    def begin(self, slot: Any) -> Path:
        if slot.directory.exists():
            shutil.rmtree(slot.directory, ignore_errors=True)
        slot.directory.mkdir(parents=True, exist_ok=True)
        return slot.directory

    def commit(self, slot: Any, manifest: Optional[dict[str, Any]] = None) -> None:
        return None


def _limited_report(
    jar: Path,
    order: list[str],
    cache: StageCache,
    checked: dict[str, Any],
    started: float,
    skipped_engines: Optional[list[dict[str, Any]]] = None,
    capability_fallback: bool = False,
    name_sanitization: Optional[dict[str, str]] = None,
    sanitized_strings_untouched: int = 0,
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
        "skipped_engines": list(skipped_engines or []),
        "capability_fallback": capability_fallback,
        "engines": [],
        "merged": {"dir": None, "files": 0, "verify": {}, "samples": []},
        "chosen": {engine: 0 for engine in order},
        "best_effort": 0,
        "best_effort_sample": [],
        "jar_classes": checked["class_count"],
        "name_sanitization": dict(name_sanitization or {}),
        "sanitized_strings_untouched": sanitized_strings_untouched,
        "unresolved_classes": 0,
        "unresolved_before_retry": 0,
        "retry_used": [],
        "retry_recovered": 0,
        "retry_chosen_counts": {engine: 0 for engine in order},
        "retry_chosen_sample": [],
        "retries": [],
        "unresolved_sample": [],
        "failure_reasons": {},
        "failures": [],
        "failures_truncated": 0,
        "ok": False,
        "limited": True,
        "deadline_s": DEFAULT_CASCADE_DEADLINE_S,
        "deadline_exceeded": False,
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
    deadline_s: Optional[float] = None,
) -> dict[str, Any]:
    started = time.monotonic()
    cascade_deadline_s = _resolve_cascade_deadline_s(deadline_s)
    cascade_deadline_at = started + cascade_deadline_s
    cascade_deadline_exceeded = False
    order = [e for e in (engines or list(ENGINES))]
    active, skipped_engines, capability_fallback = route_engines(order, major)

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
        try:
            limited_sanitization = build_name_sanitization(jar_class_keys(jar))
        except Exception:
            limited_sanitization = {}
        report = _limited_report(
            jar,
            order,
            cache,
            checked,
            started,
            skipped_engines,
            capability_fallback,
            name_sanitization=limited_sanitization,
        )
        write_json(work_dir / "decompile.json", report)
        write_json(work_dir / "chosen.json", {})
        return report

    results: list[dict[str, Any]] = []
    indexes: dict[str, dict[str, Path]] = {}
    error_sets: dict[str, set[str]] = {}
    error_counts: dict[str, dict[str, int]] = {}

    jar_keys = jar_class_keys(jar)
    all_keys: set[str] = set(jar_keys)

    # Windows-illegal class names: build one sanitized copy up front and run
    # every engine (and retry) over it; engine output keys are translated
    # back to the original jar keys at merge time. Empty map: no copy, no
    # behavior change.
    sanitization = build_name_sanitization(jar_keys)
    sanitized_jar: Optional[Path] = None
    sanitized_strings_untouched = 0
    if sanitization:
        try:
            sanitized_jar, sanitized_strings_untouched = write_sanitized_jar(
                jar, sanitization, work_dir / "sanitized.jar"
            )
        except Exception:
            sanitized_jar = None
        progress.event(
            "decompile",
            f"name sanitization: {len(sanitization)} classes renamed for Windows paths",
            sha=cache.jar_sha256[:16],
        )

    # Engines are independent processes; run them together so wall time is
    # the slowest engine rather than the sum of all four. Engines whose
    # declared class-major cap is below the jar's major are skipped (unless
    # every requested engine would be skipped, in which case the capability
    # table falls back to running them all).
    results_by_engine: dict[str, dict[str, Any]] = {}
    for engine in order:
        if engine not in active:
            assert major is not None
            results_by_engine[engine] = _skipped_result(engine, major, started)
    # Daemon threads + a queue with a deadline join. The old
    # ThreadPoolExecutor/as_completed join waited for *every* engine future
    # and ``shutdown(wait=True)`` on exit, so one engine stuck past its
    # subprocess timeout (in normalize/verify, which have no shared budget)
    # hung the whole cascade past ENGINE_TIMEOUTS. ``util.run`` itself does
    # kill its subprocess on timeout (subprocess.run timeout), so the hang
    # is this join, not the kill. On deadline expiry, still-running engines
    # get a timed_out result and later passes are skipped/gated. Audit
    # XT-09: each worker writes to a private per-run staging slot (its
    # generation) and publishes atomically on completion, so an orphaned
    # daemon can only ever finish its own staging tree — never corrupt the
    # live cache slot the caller already moved on from.
    run_generation = f"{cache.jar_sha256[:8]}-{int(started * 1000)}"
    done_queue: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue()

    def _engine_worker(engine_name: str) -> None:
        try:
            # Sanitization kwargs are passed only when active: existing
            # ``_run_engine`` callables/stubs keep the old call shape.
            extra_kwargs: dict[str, Any] = {
                "generation": run_generation,
            }
            if sanitization:
                extra_kwargs.update(
                    {
                        "sanitization": sanitization,
                        "sanitized_jar": sanitized_jar,
                        "sanitized_strings_untouched": sanitized_strings_untouched,
                    }
                )
            outcome = _run_engine(
                engine_name,
                jar,
                major,
                tools,
                cache,
                tool_ids,
                use_cache,
                jar_keys,
                **extra_kwargs,
            )
        except Exception as exc:  # a crashed worker must not strand the join
            outcome = {
                "engine": engine_name,
                "label": ENGINE_LABELS.get(engine_name, engine_name),
                "pipeline": PIPELINE_VERSION,
                "ran": True,
                "cached": False,
                "rc": None,
                "timed_out": False,
                "error": f"{type(exc).__name__}: {exc}",
                "files": 0,
                "seconds": round(time.monotonic() - started, 3),
            }
        done_queue.put((engine_name, outcome))

    for engine in active:
        threading.Thread(
            target=_engine_worker, args=(engine,), daemon=True, name=f"xtrax-decompile-{engine}"
        ).start()
    pending_engines = set(active)
    while pending_engines:
        remaining_s = cascade_deadline_at - time.monotonic()
        if remaining_s <= 0:
            cascade_deadline_exceeded = True
            progress.event(
                "decompile",
                f"deadline exceeded after {cascade_deadline_s:.0f}s; "
                f"engines still running: {', '.join(sorted(pending_engines))}",
                sha=cache.jar_sha256[:16],
            )
            for engine in sorted(pending_engines):
                results_by_engine[engine] = _deadline_engine_result(engine, started)
            break
        try:
            finished_engine, outcome = done_queue.get(timeout=min(remaining_s, 5.0))
        except queue.Empty:
            continue
        pending_engines.discard(finished_engine)
        results_by_engine[finished_engine] = outcome

    for engine in order:
        result = results_by_engine[engine]
        results.append(result)
        raw_src = cache.base / ("decompile-" + engine) / "src"
        norm_base = cache.base / ("normalize-" + engine)
        if result.get("ran"):
            map_doc = read_json(norm_base / "map.json", default={}) or {}
            if not isinstance(map_doc, dict):
                map_doc = {}
            indexes[engine] = normalized_index(
                raw_src, norm_base / "src", map_doc, jar_keys, sanitization or None
            )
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

    unresolved_before_retry = len(unresolved)
    retry_counts: dict[str, int] = {engine: 0 for engine in order}
    retry_chosen: dict[str, str] = {}
    retry_results: dict[str, dict[str, Any]] = {}
    retry_recovered = 0
    if time.monotonic() >= cascade_deadline_at:
        cascade_deadline_exceeded = True
    else:
        (
            unresolved,
            retry_counts,
            retry_chosen,
            retry_results,
            retry_recovered,
        ) = _retry_pass(
            jar,
            major,
            tools,
            work_dir,
            unresolved,
            order,
            sanitization=sanitization or None,
            sanitized_jar=sanitized_jar,
        )
    for key, engine in retry_chosen.items():
        chosen[key] = engine
        chosen_counts[engine] = chosen_counts.get(engine, 0) + 1

    # Per-class isolation: whole-jar and subset runs can silently drop a
    # class that the same engine emits from a one-class jar. Recovered
    # sources are best-effort (no standalone verify is meaningful).
    retry_used: list[str] = []
    _retry_attempts = 0
    if time.monotonic() >= cascade_deadline_at:
        cascade_deadline_exceeded = True
    else:
        unresolved, retry_used, _retry_attempts = _per_class_retry_pass(
            jar,
            tools,
            work_dir,
            unresolved,
            retry_chosen,
            merged_dir,
            merged_owner,
            sanitization=sanitization or None,
            sanitized_jar=sanitized_jar,
        )
    for key in retry_used:
        engine = retry_chosen.get(key)
        if engine is None:
            continue
        chosen[key] = engine
        chosen_counts[engine] = chosen_counts.get(engine, 0) + 1
        best_effort[key] = engine
        retry_recovered += 1

    failure_reasons, failures, failures_truncated = _collect_failures(
        unresolved, order, results_by_engine, len(jar_keys), extra_results=retry_results
    )

    merged_verify = {"files": 0}
    if chosen and not cascade_deadline_exceeded:
        remaining_s = cascade_deadline_at - time.monotonic()
        if remaining_s <= 0:
            cascade_deadline_exceeded = True
        else:
            merged_verify = verify.compile_tree(
                merged_dir,
                jar,
                work_dir / "merged-classes",
                major=major,
                timeout=max(1, min(1800, int(remaining_s))),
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
        "skipped_engines": skipped_engines,
        "capability_fallback": capability_fallback,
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
        "unresolved_before_retry": unresolved_before_retry,
        "retry_used": sorted(retry_used),
        "retry_recovered": retry_recovered,
        "retry_chosen_counts": retry_counts,
        "retry_chosen_sample": sorted(retry_chosen)[:20],
        "retries": [
            {
                "engine": engine,
                "ran": bool(item.get("ran")),
                "rc": item.get("rc"),
                "timed_out": bool(item.get("timed_out")),
                "files": int(item.get("files") or 0),
                "recovered": int(item.get("recovered") or 0),
                "output_tail": item.get("output_tail") or "",
                "stderr_tail": item.get("stderr_tail") or "",
                "seconds": item.get("seconds"),
            }
            for engine, item in retry_results.items()
        ],
        "unresolved_sample": unresolved[:20],
        "failure_reasons": failure_reasons,
        "failures": failures,
        "failures_truncated": failures_truncated,
        "deadline_s": cascade_deadline_s,
        "deadline_exceeded": cascade_deadline_exceeded,
        "name_sanitization": sanitization or {},
        "sanitized_strings_untouched": sanitized_strings_untouched,
        "seconds": round(time.monotonic() - started, 3),
    }
    write_json(work_dir / "decompile.json", report)
    write_json(work_dir / "chosen.json", chosen)
    return report
