"""MCP stdio server + job registry for xtrax.

Speaks newline-delimited JSON-RPC 2.0 on stdin/stdout (the MCP stdio
transport). Long stages (``scan`` / ``unpack`` / ``run`` / ``verify``) are
executed as background CLI jobs so an MCP client never blocks for minutes.
Jobs with the same ``stage:sha256:extra`` key coalesce while active.

Tools exposed::

    xtrax_info, xtrax_scan, xtrax_unpack, xtrax_run, xtrax_verify,
    xtrax_job, xtrax_classes, xtrax_source, xtrax_engine_errors,
    xtrax_artifacts

Run with::

    python -m xtraxlib.mcp
"""

from __future__ import annotations

import fnmatch
import json
import subprocess
import sys
import threading
import time
import uuid
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, Optional

from . import paths
from .util import read_json, sha256_file, write_json

PROTOCOL_VERSION = "2024-11-05"
MAX_STDERR_TAIL = 16_384
MAX_RESULT_CHARS = 200_000
MAX_WAIT_SECONDS = 30.0
MAX_SOURCE_LINES = 400
# Audit XT-15: bounded retention — completed jobs expire instead of growing
# the in-memory table (and their persisted JSON) without bound.
MAX_RETAINED_JOBS = 200
JOB_TTL_SECONDS = 3600.0

Runner = Callable[[list[str]], dict[str, Any]]


def _clip(text: str, limit: int = MAX_STDERR_TAIL) -> str:
    if len(text) <= limit:
        return text
    return text[: limit // 2] + "\n…\n" + text[-limit // 2 :]


def _job_id() -> str:
    return "job_" + uuid.uuid4().hex[:12]


class JobRegistry:
    """Thread-safe background job table with coalescing and bounded IO."""

    def __init__(
        self,
        root: Optional[Path] = None,
        *,
        runner: Optional[Runner] = None,
        entry: Optional[Path] = None,
    ) -> None:
        self.root = (root or (paths.WORK / "mcp")).resolve()
        self.jobs_dir = self.root / "jobs"
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        self._runner = runner
        self._entry = entry or (paths.XTRAX_DIR / "xtrax.py")
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._by_key: dict[str, str] = {}

    # ── job construction ────────────────────────────────────────────────

    def _persist(self, job: dict[str, Any]) -> None:
        try:
            write_json(self.jobs_dir / f"{job['id']}.json", self._snapshot(job))
        except OSError:
            pass

    def _snapshot(self, job: dict[str, Any]) -> dict[str, Any]:
        out = {k: v for k, v in job.items() if k not in ("_thread",)}
        return out

    def _argv_for(self, stage: str, jar: Path, extra: Optional[list[str]] = None) -> list[str]:
        if self._runner is not None:
            return [stage, str(jar), *(extra or [])]
        return [
            sys.executable,
            "-X",
            "utf8",
            str(self._entry),
            stage,
            str(jar),
            *(extra or []),
        ]

    def submit(
        self,
        stage: str,
        jar: Path,
        extra: Optional[list[str]] = None,
        *,
        coalesce_key: Optional[str] = None,
    ) -> dict[str, Any]:
        jar = jar.resolve()
        argv = self._argv_for(stage, jar, extra)
        key = coalesce_key
        if key is None:
            try:
                # Audit XT-10: options change output (engine, --extract,
                # --dir, cache use), so they must join the coalescing key —
                # same stage+jar with different extra is a different job.
                key = f"{stage}:{sha256_file(jar)}:{'|'.join(extra or [])}"
            except OSError:
                key = None
        with self._lock:
            if key is not None:
                active_id = self._by_key.get(key)
                active = self._jobs.get(active_id) if active_id else None
                if active is not None and active["status"] in ("queued", "running"):
                    return {**self._snapshot(active), "coalesced": True}
            job_id = _job_id()
            job: dict[str, Any] = {
                "id": job_id,
                "stage": stage,
                "jar": str(jar),
                "key": key,
                "argv": argv,
                "status": "queued",
                "created": time.time(),
                "started": None,
                "ended": None,
                "seconds": None,
                "returncode": None,
                "result": None,
                "error": None,
                "stderr_tail": "",
                "coalesced": False,
            }
            self._jobs[job_id] = job
            if key is not None:
                self._by_key[key] = job_id
            self._persist(job)
            thread = threading.Thread(target=self._execute, args=(job_id, argv), daemon=True)
            job["_thread"] = thread
            thread.start()
            return self._snapshot(job)

    def _execute(self, job_id: str, argv: list[str]) -> None:
        started = time.monotonic()
        with self._lock:
            job = self._jobs[job_id]
            job["status"] = "running"
            job["started"] = time.time()
            self._persist(job)
        result: Any = None
        error: Optional[str] = None
        rc: Optional[int] = None
        stderr_tail = ""
        try:
            if self._runner is not None:
                result = self._runner(argv)
                rc = 0 if isinstance(result, dict) and not result.get("error") else 1
                if rc != 0 and isinstance(result, dict):
                    error = str(result.get("error") or "stage returned error")
            else:
                proc = subprocess.run(
                    argv,
                    cwd=str(paths.ROOT),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=4 * 3600,
                )
                rc = proc.returncode
                stderr_tail = _clip(proc.stderr or "")
                raw = (proc.stdout or "").strip()
                if raw:
                    try:
                        result = json.loads(raw)
                    except ValueError:
                        result = None
                if result is None:
                    error = f"stage produced no JSON (rc {rc})"
                elif rc != 0:
                    error = (
                        str(result.get("error"))
                        if isinstance(result, dict) and result.get("error")
                        else f"stage exited {rc}"
                    )
        except subprocess.TimeoutExpired as exc:
            error = f"timeout: {exc}"
        except Exception as exc:  # noqa: BLE001 - recorded on the job
            error = f"{type(exc).__name__}: {exc}"
        finally:
            ended = time.time()
            with self._lock:
                job = self._jobs[job_id]
                job["ended"] = ended
                job["seconds"] = round(time.monotonic() - started, 3)
                job["returncode"] = rc
                job["result"] = result
                job["stderr_tail"] = stderr_tail
                if error is not None:
                    job["status"] = "error"
                    job["error"] = error
                else:
                    job["status"] = "done"
                    job.pop("error", None)
                self._persist(job)
                if self._by_key.get(str(job.get("key"))) == job_id:
                    self._by_key.pop(str(job.get("key")), None)
                self._prune_locked()

    def _prune_locked(self) -> None:
        """Expire finished jobs past TTL / retention cap. Caller holds lock.

        Persisted job JSON under jobs_dir is removed with the record so the
        on-disk table cannot grow without bound either (audit XT-15).
        """
        now = time.time()
        finished = [j for j in self._jobs.values() if j["status"] in ("done", "error")]
        finished.sort(key=lambda j: j["created"])
        excess = max(0, len(finished) - MAX_RETAINED_JOBS)
        for job in finished:
            ended = job.get("ended") or 0
            stale = ended > 0 and (now - ended) > JOB_TTL_SECONDS
            if stale or finished.index(job) < excess:
                self._jobs.pop(job["id"], None)
                try:
                    (self.jobs_dir / f"{job['id']}.json").unlink(missing_ok=True)
                except OSError:
                    pass

    # ── queries ─────────────────────────────────────────────────────────

    def get(self, job_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            job = self._jobs.get(job_id)
            return self._snapshot(job) if job is not None else None

    def wait(self, job_id: str, timeout: float = 0.0) -> Optional[dict[str, Any]]:
        deadline = time.monotonic() + max(0.0, min(float(timeout), MAX_WAIT_SECONDS))
        while True:
            with self._lock:
                job = self._jobs.get(job_id)
                if job is None:
                    return None
                snap = self._snapshot(job)
                if snap["status"] in ("done", "error"):
                    return snap
            if time.monotonic() >= deadline:
                return snap
            time.sleep(0.02)

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                self._snapshot(job)
                for job in sorted(self._jobs.values(), key=lambda j: j["created"])
            ]


# ── read-only tools ─────────────────────────────────────────────────────


def _jar_and_sha(jar_arg: str) -> tuple[Optional[Path], Optional[str], Optional[str]]:
    jar = Path(str(jar_arg)).expanduser().resolve()
    if not jar.is_file():
        return None, None, f"jar not found: {jar}"
    try:
        return jar, sha256_file(jar), None
    except OSError as exc:
        return None, None, f"cannot hash jar: {exc}"


def tool_info(_args: dict[str, Any]) -> dict[str, Any]:
    tools = paths.resolve_tools()
    return {
        "ok": True,
        "driver": paths.DRIVER_VERSION,
        "toolset": paths.TOOLSET_VERSION,
        "tools": [tool.describe() for tool in tools.values()],
        "root": str(paths.ROOT),
    }


def tool_classes(args: dict[str, Any]) -> dict[str, Any]:
    jar, _sha, err = _jar_and_sha(args.get("jar", ""))
    if jar is None:
        return {"ok": False, "error": err, "classes": []}
    pattern = str(args.get("pattern") or "*")
    package = str(args.get("package") or "").replace(".", "/").strip("/")
    limit = max(1, min(int(args.get("limit") or 100), 1000))
    offset = max(0, int(args.get("offset") or 0))
    names: list[str] = []
    try:
        with zipfile.ZipFile(jar) as zf:
            for entry in zf.namelist():
                if not entry.endswith(".class"):
                    continue
                key = entry[: -len(".class")]
                if key.startswith("META-INF/versions/") or key == "module-info":
                    continue
                if package and not (key.startswith(package + "/") or key == package):
                    continue
                if not (
                    fnmatch.fnmatch(key, pattern)
                    or fnmatch.fnmatch(key.rsplit("/", 1)[-1], pattern)
                ):
                    continue
                names.append(key)
    except (OSError, zipfile.BadZipFile) as exc:
        return {"ok": False, "error": f"cannot read jar: {exc}", "classes": []}
    names.sort()
    page = names[offset : offset + limit]
    return {
        "ok": True,
        "jar": str(jar),
        "total": len(names),
        "offset": offset,
        "limit": limit,
        "count": len(page),
        "has_more": offset + limit < len(names),
        "next_offset": offset + limit if offset + limit < len(names) else None,
        "classes": page,
    }


def _find_source(src_root: Path, class_key: str) -> Optional[Path]:
    if not class_key or "/" in class_key.replace("\\", "/") and ".." in class_key:
        return None
    parts = [p for p in class_key.replace("\\", "/").strip("/").split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        return None
    inner = any("$" in p for p in parts)
    bases = [parts[-1], parts[-1].split("$", 1)[0]] if inner else [parts[-1]]
    for base in bases:
        candidate = src_root.joinpath(*parts[:-1]) / f"{base}.java"
        if candidate.is_file():
            return candidate
        # jadx and normalized trees may use package prefixes; search suffix.
        suffix = "/".join((*parts[:-1], f"{base}.java"))
        matches = sorted(p for p in src_root.rglob(f"{base}.java") if p.as_posix().endswith(suffix))
        if matches:
            return matches[0]
    return None


def tool_source(args: dict[str, Any]) -> dict[str, Any]:
    jar, sha, err = _jar_and_sha(args.get("jar", ""))
    if jar is None or sha is None:
        return {"ok": False, "error": err}
    class_key = str(args.get("class") or "").strip()
    if not class_key:
        return {"ok": False, "error": "class argument required"}
    work = paths.jar_work_dir(sha)
    src_root = work / "src"
    engine = args.get("engine")
    if engine:
        cache_base = paths.jar_cache_dir(sha)
        candidates = [
            cache_base / f"normalize-{engine}" / "src",
            cache_base / f"decompile-{engine}" / "src",
        ]
        found_root = next((p for p in candidates if p.is_dir()), None)
        if found_root is None:
            return {"ok": False, "error": f"no cached source tree for engine {engine}"}
        src_root = found_root
    if not src_root.is_dir():
        return {
            "ok": False,
            "error": f"no source tree at {src_root}; run xtrax_run first",
        }
    path = _find_source(src_root, class_key)
    if path is None:
        return {"ok": False, "error": f"source not found for class {class_key}"}
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return {"ok": False, "error": f"cannot read source: {exc}"}
    start = max(1, int(args.get("start_line") or 1))
    end = min(len(lines), int(args.get("end_line") or (start + MAX_SOURCE_LINES - 1)))
    if end - start + 1 > MAX_SOURCE_LINES:
        end = start + MAX_SOURCE_LINES - 1
    selected = lines[start - 1 : end]
    return {
        "ok": True,
        "class": class_key,
        "path": str(path.relative_to(src_root).as_posix()),
        "total_lines": len(lines),
        "start_line": start,
        "end_line": min(end, len(lines)),
        "has_more": end < len(lines),
        "next_start_line": end + 1 if end < len(lines) else None,
        "lines": selected,
    }


def tool_engine_errors(args: dict[str, Any]) -> dict[str, Any]:
    jar, sha, err = _jar_and_sha(args.get("jar", ""))
    if jar is None or sha is None:
        return {"ok": False, "error": err}
    run_dir = paths.jar_work_dir(sha)
    report = read_json(run_dir / "decompile.json", default=None)
    if not isinstance(report, dict):
        return {"ok": False, "error": "no decompile.json; run xtrax_run first"}
    merged = report.get("merged") if isinstance(report.get("merged"), dict) else {}
    verify = merged.get("verify") if isinstance(merged.get("verify"), dict) else {}
    engines: list[dict[str, Any]] = []
    for item in report.get("engines") or []:
        if not isinstance(item, dict):
            continue
        ver = item.get("verify") if isinstance(item.get("verify"), dict) else {}
        engines.append(
            {
                "engine": item.get("engine"),
                "ran": item.get("ran"),
                "files": item.get("files"),
                "clean_files": ver.get("clean_files"),
                "source_error_files": ver.get("source_error_files"),
                "dependency_error_files": ver.get("dependency_error_files"),
                "name_invalid_files": ver.get("name_invalid_files"),
                "source_clean_ratio": ver.get("source_clean_ratio"),
                "seconds": item.get("seconds"),
            }
        )
    errors: list[dict[str, Any]] = []
    details = merged.get("error_samples") or verify.get("error_samples") or []
    if isinstance(details, list):
        errors = details[:40]
    return {
        "ok": True,
        "jar": str(jar),
        "pipeline": report.get("pipeline"),
        "map_version": report.get("map_version"),
        "chosen": report.get("chosen"),
        "unresolved_classes": report.get("unresolved_classes"),
        "jar_classes": report.get("jar_classes"),
        "merged": {
            "files": merged.get("files"),
            "dir": merged.get("dir"),
            "clean_files": verify.get("clean_files"),
            "compilable_files": verify.get("compilable_files"),
            "source_error_files": verify.get("source_error_files"),
            "dependency_error_files": verify.get("dependency_error_files"),
            "name_invalid_files": verify.get("name_invalid_files"),
            "source_clean_ratio": verify.get("source_clean_ratio"),
        },
        "engines": engines,
        "error_samples": errors,
    }


def tool_artifacts(args: dict[str, Any]) -> dict[str, Any]:
    jar, sha, err = _jar_and_sha(args.get("jar", ""))
    if jar is None or sha is None:
        return {"ok": False, "error": err}
    run_dir = paths.jar_work_dir(sha)
    cache_dir = paths.jar_cache_dir(sha)
    out: list[dict[str, Any]] = []
    for base, label in ((run_dir, "run"), (cache_dir, "cache")):
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(base).as_posix()
            depth = rel.count("/")
            if depth > 3:
                continue
            name = path.name
            if name.endswith(".class") or name.endswith(".java"):
                continue
            try:
                stat = path.stat()
            except OSError:
                continue
            out.append(
                {
                    "scope": label,
                    "path": str(path),
                    "relative": rel,
                    "size": stat.st_size,
                    "mtime": stat.st_mtime,
                }
            )
    return {"ok": True, "jar": str(jar), "sha256": sha, "artifacts": out[:200]}


# ── job submission tools ────────────────────────────────────────────────


def _submit_tool(
    registry: JobRegistry,
    stage: str,
    args: dict[str, Any],
    extra: list[str],
) -> dict[str, Any]:
    jar_arg = args.get("jar")
    if not jar_arg:
        return {"ok": False, "error": "jar argument required"}
    jar, _sha, err = _jar_and_sha(str(jar_arg))
    if jar is None:
        return {"ok": False, "error": err}
    job = registry.submit(stage, jar, extra)
    wait_seconds = float(args.get("wait_seconds") or 0)
    if wait_seconds > 0:
        job = registry.wait(job["id"], wait_seconds) or job
    return {
        "ok": True,
        "job_id": job["id"],
        "status": job["status"],
        "stage": stage,
        "coalesced": job.get("coalesced", False),
        "seconds": job.get("seconds"),
        "poll": "xtrax_job",
        "result": job.get("result") if job["status"] == "done" else None,
        "error": job.get("error"),
    }


def tool_scan(registry: JobRegistry, args: dict[str, Any]) -> dict[str, Any]:
    extra = ["--no-cache"] if args.get("no_cache") else []
    return _submit_tool(registry, "scan", args, extra)


def tool_unpack(registry: JobRegistry, args: dict[str, Any]) -> dict[str, Any]:
    extra = []
    if args.get("extract"):
        extra.append("--extract")
    if args.get("no_cache"):
        extra.append("--no-cache")
    return _submit_tool(registry, "unpack", args, extra)


def tool_run(registry: JobRegistry, args: dict[str, Any]) -> dict[str, Any]:
    extra = []
    engine = args.get("engine")
    if engine:
        extra += ["--engine", str(engine)]
    if args.get("no_cache"):
        extra.append("--no-cache")
    return _submit_tool(registry, "run", args, extra)


def tool_verify(registry: JobRegistry, args: dict[str, Any]) -> dict[str, Any]:
    extra = []
    if args.get("dir"):
        extra += ["--dir", str(args["dir"])]
    if args.get("no_cache"):
        extra.append("--no-cache")
    return _submit_tool(registry, "verify", args, extra)


def tool_job(registry: JobRegistry, args: dict[str, Any]) -> dict[str, Any]:
    job_id = str(args.get("job_id") or "")
    if not job_id:
        return {"ok": False, "error": "job_id argument required"}
    wait_seconds = float(args.get("wait_seconds") or 0)
    job = registry.wait(job_id, wait_seconds) if wait_seconds > 0 else registry.get(job_id)
    if job is None:
        return {"ok": False, "error": f"unknown job: {job_id}"}
    if args.get("include_jobs"):
        job = {**job, "jobs": registry.list()}
    return {
        "ok": job["status"] != "error",
        "job_id": job["id"],
        "stage": job["stage"],
        "status": job["status"],
        "seconds": job.get("seconds"),
        "returncode": job.get("returncode"),
        "error": job.get("error"),
        "stderr_tail": job.get("stderr_tail") if job["status"] == "error" else "",
        "result": job.get("result") if job["status"] == "done" else None,
    }


TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "xtrax_info",
        "description": "List resolved xtrax tools, driver/toolset versions and root paths.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "xtrax_scan",
        "description": "Fingerprint a jar in a background job (archive + class-file structure).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "jar": {"type": "string"},
                "no_cache": {"type": "boolean"},
                "wait_seconds": {"type": "number", "maximum": MAX_WAIT_SECONDS},
            },
            "required": ["jar"],
        },
    },
    {
        "name": "xtrax_unpack",
        "description": (
            "Detect loaders/packers and archive layout; optional extraction, background job."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "jar": {"type": "string"},
                "extract": {"type": "boolean"},
                "no_cache": {"type": "boolean"},
                "wait_seconds": {"type": "number", "maximum": MAX_WAIT_SECONDS},
            },
            "required": ["jar"],
        },
    },
    {
        "name": "xtrax_run",
        "description": "Run fingerprint + decompile cascade + merge + verify in a background job.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "jar": {"type": "string"},
                "engine": {"type": "string"},
                "no_cache": {"type": "boolean"},
                "wait_seconds": {"type": "number", "maximum": MAX_WAIT_SECONDS},
            },
            "required": ["jar"],
        },
    },
    {
        "name": "xtrax_verify",
        "description": "Compile a source tree against the jar via DiagCompile in a background job.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "jar": {"type": "string"},
                "dir": {"type": "string"},
                "no_cache": {"type": "boolean"},
                "wait_seconds": {"type": "number", "maximum": MAX_WAIT_SECONDS},
            },
            "required": ["jar"],
        },
    },
    {
        "name": "xtrax_job",
        "description": (
            "Poll a background job; wait_seconds blocks up to 30s without holding an engine."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "wait_seconds": {"type": "number", "maximum": MAX_WAIT_SECONDS},
                "include_jobs": {"type": "boolean"},
            },
            "required": ["job_id"],
        },
    },
    {
        "name": "xtrax_classes",
        "description": "Paginated class-key listing from a jar with glob and package filters.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "jar": {"type": "string"},
                "pattern": {"type": "string"},
                "package": {"type": "string"},
                "limit": {"type": "integer", "maximum": 1000},
                "offset": {"type": "integer"},
            },
            "required": ["jar"],
        },
    },
    {
        "name": "xtrax_source",
        "description": "Read a bounded slice of one recovered class's Java source.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "jar": {"type": "string"},
                "class": {"type": "string"},
                "engine": {"type": "string"},
                "start_line": {"type": "integer"},
                "end_line": {"type": "integer"},
            },
            "required": ["jar", "class"],
        },
    },
    {
        "name": "xtrax_engine_errors",
        "description": "Per-engine verify summary and merged error/unresolved summary for a jar.",
        "inputSchema": {
            "type": "object",
            "properties": {"jar": {"type": "string"}},
            "required": ["jar"],
        },
    },
    {
        "name": "xtrax_artifacts",
        "description": "List run/cache artifact files for a jar (bounded, metadata only).",
        "inputSchema": {
            "type": "object",
            "properties": {"jar": {"type": "string"}},
            "required": ["jar"],
        },
    },
]


def _serialise_result(payload: Any) -> dict[str, Any]:
    text = json.dumps(payload, ensure_ascii=False)
    if len(text) > MAX_RESULT_CHARS:
        text = json.dumps(
            {
                "ok": False,
                "error": f"tool result exceeds {MAX_RESULT_CHARS} chars; narrow the request",
                "truncated": True,
            }
        )
    return {
        "content": [{"type": "text", "text": text}],
        "isError": not bool(isinstance(payload, dict) and payload.get("ok", True)),
    }


class MCPServer:
    def __init__(self, registry: JobRegistry) -> None:
        self.registry = registry

    def _handlers(self) -> dict[str, Callable[[dict[str, Any]], Any]]:
        r = self.registry
        return {
            "xtrax_info": lambda a: tool_info(a),
            "xtrax_scan": lambda a: tool_scan(r, a),
            "xtrax_unpack": lambda a: tool_unpack(r, a),
            "xtrax_run": lambda a: tool_run(r, a),
            "xtrax_verify": lambda a: tool_verify(r, a),
            "xtrax_job": lambda a: tool_job(r, a),
            "xtrax_classes": lambda a: tool_classes(a),
            "xtrax_source": lambda a: tool_source(a),
            "xtrax_engine_errors": lambda a: tool_engine_errors(a),
            "xtrax_artifacts": lambda a: tool_artifacts(a),
        }

    def handle(self, message: Any) -> Optional[dict[str, Any]]:
        if isinstance(message, list):
            return {"batch": [self.handle(item) for item in message if item is not None]}
        if not isinstance(message, dict):
            return _error(None, -32600, "invalid request")
        request_id = message.get("id")
        method = message.get("method")
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        if not isinstance(method, str):
            return _error(request_id, -32600, "invalid request: method missing")
        if message.get("jsonrpc") != "2.0" and "id" in message:
            return _error(request_id, -32600, "jsonrpc must be 2.0")
        if method.startswith("notifications/"):
            return None
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "xtrax", "version": paths.DRIVER_VERSION},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": request_id, "result": {}}
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {"tools": TOOL_SPECS},
            }
        if method == "tools/call":
            name = params.get("name")
            arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            handlers = self._handlers()
            handler = handlers.get(str(name))
            if handler is None:
                return _error(request_id, -32601, f"unknown tool: {name}")
            try:
                payload = handler(arguments)
            except Exception as exc:  # noqa: BLE001 - report through protocol
                payload = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": _serialise_result(payload),
            }
        return _error(request_id, -32601, f"method not found: {method}")

    def serve(self, stdin=None, stdout=None) -> int:
        inp = stdin or sys.stdin
        out = stdout or sys.stdout
        for line in inp:
            text = line.strip()
            if not text:
                continue
            try:
                message = json.loads(text)
            except ValueError:
                response = _error(None, -32700, "parse error")
            else:
                response = self.handle(message)
            if response is None:
                continue
            try:
                out.write(json.dumps(response, ensure_ascii=False) + "\n")
                out.flush()
            except (BrokenPipeError, OSError):
                return 0
        return 0


def _error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def main() -> int:
    root = paths.WORK / "mcp"
    return MCPServer(JobRegistry(root)).serve()


if __name__ == "__main__":
    raise SystemExit(main())
