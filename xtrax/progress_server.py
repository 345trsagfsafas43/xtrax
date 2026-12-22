"""Live progress dashboard for the xtrax work tree.

Serves one HTML page and a JSON status endpoint that is recomputed from the
real cache/report files on every request, so the page shows the pipeline as it
runs rather than a hand-maintained mockup.

    python xtrax\progress_server.py --port 8765 --open

The page polls ``/api/status`` every 1.5 s. Nothing is written except the
optional activity log emitted by the stages themselves.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from xtraxlib import (  # noqa: E402
    decompile,
    normalize,
    patch as patch_stage,
    paths,
    progress,
    unpack as unpack_stage,
)
from xtraxlib.cache import StageCache  # noqa: E402
from xtraxlib.util import sha256_file  # noqa: E402

HTML_PATH = HERE / "progress.html"
ROOT = HERE.parent
PIPELINE_VERSION = int(getattr(decompile, "PIPELINE_VERSION", 0) or 0)
MAP_VERSION = str(getattr(normalize, "MAP_VERSION", ""))
GRADE_RANK = {"F": 0, "D": 1, "C": 2, "B": 3, "A": 4}
RANK_GRADE = {v: k for k, v in GRADE_RANK.items()}
ACTIVE_WINDOW = 25.0

_SELFTEST_LOCK = threading.Lock()
_SELFTEST_CACHE: dict[str, Any] = {
    "key": None,
    "tests": None,
    "cli_tests": None,
    "unpack_tests": None,
    "mcp_tests": None,
    "updater_tests": None,
    "rust_tests": None,
    "patch_tests": None,
    "mcp_probe": None,
    "updater_probe": None,
    "rust_probe": None,
    "patch_probe": None,
    "driver": None,
}
_PYTEST_PYTHON: Optional[str] = None

GATES = [
    ("driver_core", "Driver core", 80, "CLI contract, stage isolation, exit codes"),
    (
        "fingerprint_engine",
        "Fingerprint engine",
        95,
        "Archive + bytecode structure scan",
    ),
    ("fingerprint_rules", "Fingerprint rules", 20, "Structural family detectors"),
    ("normalize", "Normalize", 10, "Illegal JVM names rewritten before verify"),
    ("decompile_cascade", "Decompile cascade", 60, "Four engines, per-class fallback"),
    ("merge", "Merge", 78, "Best clean engine per class"),
    ("verify", "Verify", 80, "javac source/dependency/name partition"),
    ("cache", "Cache", 80, "SHA-256 keyed stage slots"),
    ("run", "Run", 78, "scan + decompile + verify in one call"),
    ("unpack_deobf", "Unpack / deobf", 0, "Loader dumping and deobfuscation"),
    ("patch", "Patch", 0, "Bytecode rule engine + oracle"),
    ("corpus", "Corpus", 55, "Plain / Branchlock / Skidfuscator benchmark"),
    ("rust_exe", "Rust exe", 0, "Single-file driver"),
    ("mcp", "MCP", 0, "Job registry for subagents"),
    ("autoupdate", "Autoupdate", 0, "Signed versioned payloads"),
    ("tests", "Tests / grading", 10, "Repeatable self-check command"),
]


def _read(path: Path, default: Any = None) -> Any:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def _mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0


def _age(path: Path) -> float:
    mtime = _mtime(path)
    return max(0.0, time.time() - mtime) if mtime else 1e9


def _tree_signature() -> str:
    """Fingerprint every file a self-test run depends on (size+mtime)."""
    parts: list[str] = []
    roots = [
        HERE / "xtrax.py",
        HERE / "xtraxlib",
        HERE / "tests",
        HERE / "rules",
        HERE / "Cargo.toml",
        HERE / "src",
        ROOT / "corpus" / "configs" / "patch-plain.json",
    ]
    for base in roots:
        if base.is_file():
            files = [base]
        elif base.is_dir():
            files = sorted(
                p
                for p in base.rglob("*")
                if p.is_file() and "__pycache__" not in p.parts and ".pytest_cache" not in p.parts
            )
        else:
            continue
        for path in files:
            try:
                st = path.stat()
            except OSError:
                continue
            try:
                rel = path.relative_to(HERE).as_posix()
            except ValueError:
                rel = path.relative_to(ROOT).as_posix()
            parts.append(f"{rel}:{st.st_size}:{st.st_mtime_ns}")
    for profile in ("release", "debug"):
        for name in ("xtrax.exe", "xtrax"):
            candidate = HERE / "target" / profile / name
            if candidate.is_file():
                st = candidate.stat()
                parts.append(f"bin:{profile}/{name}:{st.st_size}:{st.st_mtime_ns}")
                break
        else:
            continue
        break
    return "|".join(parts)


def _python_for_tests() -> str:
    """Resolve an interpreter that actually has pytest installed."""
    global _PYTEST_PYTHON
    if _PYTEST_PYTHON:
        return _PYTEST_PYTHON
    import shutil

    candidates: list[str] = [
        os.environ.get("XTRAX_PYTHON", ""),
        sys.executable,
        str(Path.home() / "AppData" / "Local" / "Programs" / "Python" / "Python311" / "python.exe"),
        shutil.which("python") or "",
        shutil.which("python3") or "",
    ]
    seen: set[str] = set()
    ordered = [c for c in candidates if c and not (c in seen or seen.add(c))]
    for exe in ordered:
        if not Path(exe).exists():
            continue
        try:
            proc = subprocess.run(
                [exe, "-X", "utf8", "-c", "import pytest"],
                capture_output=True,
                timeout=15,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if proc.returncode == 0:
            _PYTEST_PYTHON = exe
            return exe
    _PYTEST_PYTHON = sys.executable
    return _PYTEST_PYTHON


def _run_pytest(args: list[str], timeout: int = 180) -> dict[str, Any]:
    started = time.monotonic()
    cmd = [_python_for_tests(), "-X", "utf8", "-m", "pytest", *args, "-q"]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(HERE.parent),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "ok": False,
            "rc": -1,
            "passed": 0,
            "failed": 0,
            "errors": 0,
            "seconds": round(time.monotonic() - started, 2),
            "summary": f"{type(exc).__name__}: {exc}",
        }
    text = (proc.stdout or "") + "\n" + (proc.stderr or "")

    def _count(word: str) -> int:
        match = re.search(r"(\d+) " + word, text)
        return int(match.group(1)) if match else 0

    lines = [line.strip() for line in text.splitlines() if line.strip()]
    summary = lines[-1] if lines else ""
    return {
        "ok": proc.returncode == 0,
        "rc": proc.returncode,
        "passed": _count("passed"),
        "failed": _count("failed"),
        "errors": _count("error"),
        "seconds": round(time.monotonic() - started, 2),
        "summary": summary[:200],
    }


def _run_entry(*args: str, timeout: int = 45) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [_python_for_tests(), "-X", "utf8", str(HERE / "xtrax.py"), *args],
        cwd=str(HERE.parent),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def _driver_probe() -> dict[str, Any]:
    """Exercise the CLI contract directly: JSON on stdout, exit codes, flags."""
    started = time.monotonic()
    checks: dict[str, bool] = {}

    try:
        proc = _run_entry("info")
        payload = json.loads(proc.stdout)
        checks["info_one_json"] = (
            proc.returncode == 0
            and isinstance(payload, dict)
            and payload.get("stage") == "info"
            and bool(payload.get("tools"))
            and proc.stderr == ""
        )
    except Exception:  # noqa: BLE001 - a failed check is evidence
        checks["info_one_json"] = False

    try:
        missing = HERE.parent / "corpus" / "__missing__.jar"
        proc = _run_entry("scan", str(missing))
        payload = json.loads(proc.stdout)
        checks["missing_jar_json_error"] = (
            proc.returncode == 1
            and isinstance(payload, dict)
            and payload.get("stage") == "scan"
            and "jar not found" in str(payload.get("error", ""))
        )
    except Exception:  # noqa: BLE001
        checks["missing_jar_json_error"] = False

    try:
        proc = _run_entry("--help")
        checks["help_lists_stages"] = proc.returncode == 0 and all(
            name in proc.stdout
            for name in ("info", "scan", "decompile", "normalize", "verify", "run")
        )
    except Exception:  # noqa: BLE001
        checks["help_lists_stages"] = False

    try:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "probe.json"
            proc = _run_entry("--out", str(out), "info")
            stdout_payload = json.loads(proc.stdout)
            file_payload = json.loads(out.read_text(encoding="utf-8"))
            checks["out_flag_matches_stdout"] = (
                proc.returncode == 0 and stdout_payload == file_payload
            )
    except Exception:  # noqa: BLE001
        checks["out_flag_matches_stdout"] = False

    passed = sum(1 for ok in checks.values() if ok)
    return {
        "checks": checks,
        "passed": passed,
        "total": len(checks),
        "seconds": round(time.monotonic() - started, 2),
    }


_SELFTEST_INFLIGHT: Optional[str] = None

RUST_CORPUS = (
    ("plain", ("corpus", "plain", "sample.jar"), "unmarked"),
    ("branchlock", ("corpus", "branchlock", "sample-bl.jar"), "branchlock"),
    ("skidfuscator", ("corpus", "skidfuscator", "sample-skid.jar"), "skidfuscator"),
)


def _rust_exe() -> Optional[Path]:
    for profile in ("release", "debug"):
        for name in ("xtrax.exe", "xtrax"):
            candidate = HERE / "target" / profile / name
            if candidate.is_file():
                return candidate
    return None


def _mcp_probe() -> dict[str, Any]:
    """Speak JSON-RPC to the real stdio MCP server: init, tools/list, tools/call."""
    started = time.monotonic()
    messages = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "progress-probe", "version": "1"},
            },
        },
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "xtrax_info", "arguments": {}},
        },
    ]
    stdin_text = "".join(json.dumps(m) + "\n" for m in messages)
    try:
        proc = subprocess.run(
            [_python_for_tests(), "-X", "utf8", "-m", "xtraxlib.mcp"],
            cwd=str(HERE),
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        responses: dict[Any, dict[str, Any]] = {}
        for line in (proc.stdout or "").splitlines():
            text = line.strip()
            if not text:
                continue
            doc = json.loads(text)
            if isinstance(doc, dict) and "id" in doc:
                responses[doc["id"]] = doc
        init = responses.get(1) or {}
        init_result = init.get("result") if isinstance(init.get("result"), dict) else {}
        tools_doc = responses.get(2) or {}
        tools_result = tools_doc.get("result") if isinstance(tools_doc.get("result"), dict) else {}
        tools = [
            t.get("name")
            for t in tools_result.get("tools", [])
            if isinstance(t, dict) and t.get("name")
        ]
        call = responses.get(3) or {}
        call_result = call.get("result") if isinstance(call.get("result"), dict) else {}
        content = call_result.get("content") or []
        info_ok = False
        if content and isinstance(content[0], dict):
            try:
                payload = json.loads(content[0].get("text", ""))
                info_ok = (
                    isinstance(payload, dict)
                    and not call_result.get("isError")
                    and bool(payload.get("ok", True))
                )
            except ValueError:
                info_ok = False
        return {
            "ok": proc.returncode == 0
            and init_result.get("protocolVersion") == "2024-11-05"
            and bool(init_result.get("serverInfo")),
            "tools": len(tools),
            "tool_names": tools,
            "info_ok": info_ok,
            "protocol": init_result.get("protocolVersion"),
            "seconds": round(time.monotonic() - started, 2),
        }
    except Exception as exc:  # noqa: BLE001 - a failed probe is evidence
        return {
            "ok": False,
            "tools": 0,
            "tool_names": [],
            "info_ok": False,
            "error": f"{type(exc).__name__}: {exc}",
        }


def _updater_probe() -> dict[str, Any]:
    started = time.monotonic()
    code = (
        f"import json, sys; sys.path.insert(0, {str(HERE)!r}); "
        "from xtraxlib import updater; print(json.dumps(updater.selftest()))"
    )
    try:
        proc = subprocess.run(
            [_python_for_tests(), "-X", "utf8", "-c", code],
            cwd=str(HERE.parent),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        payload = json.loads(proc.stdout)
        return {
            "ok": proc.returncode == 0 and bool(payload.get("ok")),
            "passed": int(payload.get("passed") or 0),
            "total": int(payload.get("total") or 0),
            "seconds": round(time.monotonic() - started, 2),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "passed": 0,
            "total": 0,
            "error": f"{type(exc).__name__}: {exc}",
        }


def _rust_probe() -> dict[str, Any]:
    started = time.monotonic()
    exe = _rust_exe()
    if exe is None:
        return {"built": False, "ok": False, "parity_ok": False, "scans": []}
    probe: dict[str, Any] = {
        "built": True,
        "exe": str(exe),
        "exe_bytes": exe.stat().st_size,
        "ok": False,
        "parity_ok": False,
        "scans": [],
    }
    try:
        info = subprocess.run(
            [str(exe), "info"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        info_doc = json.loads(info.stdout)
        probe["info_ok"] = (
            info.returncode == 0
            and info_doc.get("stage") == "info"
            and info_doc.get("native") is True
        )
        probe["version"] = info_doc.get("version")
    except Exception:  # noqa: BLE001
        probe["info_ok"] = False
    scans: list[dict[str, Any]] = []
    for name, parts, expected_family in RUST_CORPUS:
        jar = ROOT.joinpath(*parts)
        if not jar.is_file():
            continue
        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                [str(exe), "scan", str(jar)],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
            doc = json.loads(proc.stdout)
            verdict = doc.get("verdict") if isinstance(doc.get("verdict"), dict) else {}
            scans.append(
                {
                    "name": name,
                    "ok": proc.returncode == 0 and doc.get("stage") == "fingerprint",
                    "sha_match": proc.returncode == 0 and doc.get("sha256") == sha256_file(jar),
                    "family": verdict.get("family"),
                    "family_match": verdict.get("family") == expected_family,
                    "classes": (doc.get("archive") or {}).get("classes"),
                    "signals": len(doc.get("signals") or []),
                    "seconds": round(time.monotonic() - t0, 3),
                }
            )
        except Exception as exc:  # noqa: BLE001
            scans.append({"name": name, "ok": False, "error": f"{type(exc).__name__}: {exc}"})
    probe["scans"] = scans
    probe["ok"] = bool(probe.get("info_ok")) and bool(scans) and all(s.get("ok") for s in scans)
    probe["parity_ok"] = probe["ok"] and all(
        s.get("sha_match") and s.get("family_match") for s in scans
    )
    probe["seconds"] = round(time.monotonic() - started, 2)
    return probe


def _patch_probe() -> dict[str, Any]:
    """Run the real patch engine on the sample jar, then execute both jars."""
    started = time.monotonic()
    jar = ROOT / "corpus" / "plain" / "sample.jar"
    rules = ROOT / "corpus" / "configs" / "patch-plain.json"
    if not jar.is_file() or not rules.is_file():
        return {
            "ok": False,
            "present": False,
            "error": "sample jar or oracle rules missing",
        }
    out = ROOT / "work" / "patch_probe" / "sample-patched.jar"
    script = r"""
import json, shutil, subprocess, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from xtraxlib import patch as p
jar, rules, out = Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4])
out.parent.mkdir(parents=True, exist_ok=True)
if out.exists():
    out.unlink()
res = p.patch_jar(jar, rules, out)
java = shutil.which("java")
def run(target):
    if not java or not target.is_file():
        return None
    try:
        proc = subprocess.run(
            [java, "-Xverify:all", "-jar", str(target), "guest", "bad"],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=60,
        )
    except Exception as exc:
        return {"rc": -1, "error": f"{type(exc).__name__}: {exc}"}
    return {
        "rc": proc.returncode,
        "licensed": "status=ok" in proc.stdout,
        "unlicensed": "status=unlicensed" in proc.stdout,
        "tier_pro": "tier=pro level=2" in proc.stdout,
        "stderr": proc.stderr[-300:],
    }
applied = res.get("applied") or []
first = applied[0] if applied and isinstance(applied[0], dict) else {}
orig = first.get("original") if isinstance(first.get("original"), dict) else {}
patched = first.get("patched") if isinstance(first.get("patched"), dict) else {}
artifact_ok = bool(
    res.get("changed_classes")
    and out.is_file()
    and p.sha256_file(out) == res.get("patched_sha256")
)
print(json.dumps({
    "ok": False,
    "present": True,
    "patch_version": res.get("patch_version"),
    "rules_name": (res.get("rules") or {}).get("name"),
    "rules_sha256": (res.get("rules") or {}).get("sha256"),
    "jar_sha256": res.get("sha256"),
    "applied": res.get("applied_count"),
    "skipped": res.get("skipped_count"),
    "errors": res.get("error_count"),
    "changed_classes": res.get("changed_classes"),
    "changed_entries": res.get("changed_entries"),
    "target": {
        "rule": first.get("rule"),
        "kind": first.get("kind"),
        "class": first.get("class"),
        "method": first.get("method"),
        "descriptor": first.get("descriptor"),
        "orig_hex": orig.get("code_hex"),
        "orig_len": orig.get("code_len"),
        "patched_hex": patched.get("code_hex"),
        "version_ok": res.get("patch_version") == p.PATCH_VERSION,
    },
    "patched_sha256": res.get("patched_sha256"),
    "artifact_ok": artifact_ok,
    "original_run": run(jar),
    "patched_run": run(out),
}))
"""
    try:
        proc = subprocess.run(
            [
                _python_for_tests(),
                "-X",
                "utf8",
                "-c",
                script,
                str(HERE),
                str(jar),
                str(rules),
                str(out),
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        payload = json.loads(proc.stdout)
        if not isinstance(payload, dict):
            raise ValueError("probe output is not a JSON object")
        target = payload.get("target") or {}
        orig_run = payload.get("original_run") or {}
        pat_run = payload.get("patched_run") or {}
        engine_ok = (
            bool(payload.get("present"))
            and payload.get("errors") == 0
            and payload.get("applied") == 1
            and payload.get("changed_classes") == 1
            and payload.get("changed_entries") == ["sample/License.class"]
            and bool(target.get("version_ok"))
            and target.get("class") == "sample/License"
            and target.get("method") == "verify"
            and target.get("descriptor") == "()Z"
            and target.get("orig_len") == 37
            and target.get("patched_hex") == "04ac"
            and bool(payload.get("artifact_ok"))
        )
        jvm_ok = bool(
            orig_run.get("rc") == 0
            and orig_run.get("unlicensed")
            and not orig_run.get("licensed")
            and pat_run.get("rc") == 0
            and pat_run.get("licensed")
            and not pat_run.get("unlicensed")
            and pat_run.get("tier_pro")
        )
        payload["engine_ok"] = engine_ok
        payload["jvm_ok"] = jvm_ok
        payload["ok"] = engine_ok
        payload["oracle_ok"] = engine_ok and jvm_ok
        payload["seconds"] = round(time.monotonic() - started, 2)
        return payload
    except Exception as exc:  # noqa: BLE001 - a failed probe is evidence
        return {
            "ok": False,
            "present": True,
            "oracle_ok": False,
            "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.monotonic() - started, 2),
        }


def _selftest_refresh(key: str) -> None:
    global _SELFTEST_INFLIGHT
    try:
        tests = _run_pytest(["xtrax/tests"])
        cli_tests = _run_pytest(["xtrax/tests/test_cli.py"])
        unpack_tests = _run_pytest(["xtrax/tests/test_unpack.py"])
        mcp_tests = _run_pytest(["xtrax/tests/test_mcp.py"])
        updater_tests = _run_pytest(["xtrax/tests/test_updater.py"])
        rust_tests = _run_pytest(["xtrax/tests/test_rust_scan.py"])
        patch_tests = _run_pytest(["xtrax/tests/test_patch.py"])
        driver = _driver_probe()
        mcp_probe = _mcp_probe()
        updater_probe = _updater_probe()
        rust_probe = _rust_probe()
        patch_probe = _patch_probe()
        with _SELFTEST_LOCK:
            _SELFTEST_CACHE.update(
                key=key,
                tests=tests,
                cli_tests=cli_tests,
                unpack_tests=unpack_tests,
                mcp_tests=mcp_tests,
                updater_tests=updater_tests,
                rust_tests=rust_tests,
                patch_tests=patch_tests,
                mcp_probe=mcp_probe,
                updater_probe=updater_probe,
                rust_probe=rust_probe,
                patch_probe=patch_probe,
                driver=driver,
            )
    finally:
        with _SELFTEST_LOCK:
            if _SELFTEST_INFLIGHT == key:
                _SELFTEST_INFLIGHT = None


def _selftest_state() -> dict[str, Any]:
    """Return cached self-test evidence, refreshing in the background when stale.

    The HTTP status endpoint must answer within one poll interval, so a
    changed source tree kicks off a single background measurement instead of
    blocking the request.
    """
    global _SELFTEST_INFLIGHT
    key = _tree_signature()
    with _SELFTEST_LOCK:
        if _SELFTEST_CACHE.get("key") != key and _SELFTEST_INFLIGHT != key:
            _SELFTEST_INFLIGHT = key
            threading.Thread(target=_selftest_refresh, args=(key,), daemon=True).start()
        return {
            "key": _SELFTEST_CACHE.get("key"),
            "tests": _SELFTEST_CACHE.get("tests")
            or {"ok": False, "rc": None, "passed": 0, "summary": "selftest running"},
            "cli_tests": _SELFTEST_CACHE.get("cli_tests") or {},
            "unpack_tests": _SELFTEST_CACHE.get("unpack_tests") or {},
            "mcp_tests": _SELFTEST_CACHE.get("mcp_tests") or {},
            "updater_tests": _SELFTEST_CACHE.get("updater_tests") or {},
            "rust_tests": _SELFTEST_CACHE.get("rust_tests") or {},
            "patch_tests": _SELFTEST_CACHE.get("patch_tests") or {},
            "mcp_probe": _SELFTEST_CACHE.get("mcp_probe") or {},
            "updater_probe": _SELFTEST_CACHE.get("updater_probe") or {},
            "rust_probe": _SELFTEST_CACHE.get("rust_probe") or {},
            "patch_probe": _SELFTEST_CACHE.get("patch_probe") or {},
            "driver": _SELFTEST_CACHE.get("driver") or {},
            "pending": _SELFTEST_CACHE.get("key") != key,
        }


def _grade_ratio(ratio: Optional[float], invalid: int = 0, unresolved: int = 0) -> tuple[str, int]:
    if ratio is None:
        return "F", 10
    score = max(0, min(100, round(float(ratio) * 100, 1)))
    if invalid:
        return "F", min(score, 35)
    if ratio >= 0.995 and unresolved == 0:
        return "A", 96
    if ratio >= 0.99:
        return "A", 92
    if ratio >= 0.95:
        return "B", 84
    if ratio >= 0.9:
        return "C", 74
    if ratio >= 0.8:
        return "D", 64
    return "F", max(20, score)


def _sha16_of_run(run_dir: Path, fingerprint: dict) -> str:
    sha = str(fingerprint.get("sha256") or "")
    return sha[:16] if sha else run_dir.name


def discover_targets() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    runs = paths.RUNS_ROOT
    if not runs.is_dir():
        return out
    for run_dir in sorted(runs.iterdir()):
        if not run_dir.is_dir():
            continue
        fp = _read(run_dir / "fingerprint.json", {}) or {}
        if not isinstance(fp, dict) or not fp:
            continue
        sha = str(fp.get("sha256") or "")
        verdict = fp.get("verdict") or {}
        out.append(
            {
                "id": _sha16_of_run(run_dir, fp),
                "sha256": sha,
                "jar": fp.get("jar") or "",
                "name": Path(str(fp.get("jar") or run_dir.name)).name,
                "classes": int((fp.get("archive") or {}).get("classes") or 0),
                "family": verdict.get("family") or "?",
                "label": verdict.get("label") or "",
                "confidence": verdict.get("confidence"),
                "size_human": fp.get("size_human") or "",
                "updated": _mtime(run_dir / "fingerprint.json"),
            }
        )
    out.sort(key=lambda item: (-item["classes"], item["name"]))
    return out


def _stage_record(slot: Path) -> dict[str, Any]:
    result = _read(slot / "result.json", {}) or {}
    meta = _read(slot / "meta.json", {}) or {}
    if not isinstance(result, dict):
        result = {}
    if not isinstance(meta, dict):
        meta = {}
    summary: dict[str, Any] = {}
    for key in (
        "files",
        "renamed_files",
        "class_names",
        "generic_names",
        "tokens_rewritten",
        "vf_constructors_fixed",
        "seconds",
        "engine",
        "ran",
        "cached",
        "pipeline",
        "rc",
    ):
        if key in result:
            summary[key] = result[key]
    if isinstance(result.get("verify"), dict):
        summary["verify"] = result["verify"]
    if isinstance(result.get("normalize"), dict):
        summary["normalize"] = {
            k: result["normalize"].get(k)
            for k in ("files", "renamed_files", "tokens_rewritten", "seconds")
            if k in result["normalize"]
        }
    return {
        "stage": slot.name,
        "state": "done" if result else ("running" if _age(slot) < ACTIVE_WINDOW else "partial"),
        "age": round(_age(slot), 1),
        "mtime": _mtime(slot),
        "has_meta": bool(meta),
        "summary": summary,
    }


def _events_from_stages(stages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Synthesise an activity feed from cache slots when no log exists yet."""
    out: list[dict[str, Any]] = []
    for stage in stages:
        summary = stage.get("summary") or {}
        files = summary.get("files")
        seconds = summary.get("seconds")
        parts: list[str] = []
        if files:
            parts.append(f"{files} files")
        if summary.get("renamed_files"):
            parts.append(f"{summary['renamed_files']} renamed")
        if summary.get("tokens_rewritten"):
            parts.append(f"{summary['tokens_rewritten']} tokens")
        if isinstance(seconds, (int, float)):
            parts.append(f"{seconds:.1f}s")
        verify = summary.get("verify") if isinstance(summary.get("verify"), dict) else {}
        if verify.get("clean_files") is not None:
            parts.append(f"{verify.get('clean_files')} clean")
        if verify.get("name_invalid_files"):
            parts.append(f"{verify.get('name_invalid_files')} name-invalid")
        if verify.get("source_error_files"):
            parts.append(f"{verify.get('source_error_files')} source errors")
        if not parts:
            continue
        out.append(
            {
                "ts": stage.get("mtime") or 0.0,
                "kind": stage["stage"],
                "message": " · ".join(parts),
                "synthetic": True,
            }
        )
    out.sort(key=lambda e: float(e.get("ts") or 0))
    return out[-60:]


def _engine_state(
    engine: str,
    cache_base: Path,
    jar_sha: str = "",
    tool_ids: Optional[dict[str, str]] = None,
) -> dict[str, Any]:
    raw_slot = cache_base / ("decompile-" + engine)
    norm_slot = cache_base / ("normalize-" + engine)
    raw = _read(raw_slot / "result.json", {}) or {}
    norm = _read(norm_slot / "result.json", {}) or {}
    meta = _read(raw_slot / "meta.json", {}) or {}
    if not isinstance(raw, dict):
        raw = {}
    if not isinstance(norm, dict):
        norm = {}
    if not isinstance(meta, dict):
        meta = {}

    expected_key = None
    if jar_sha and tool_ids:
        cache = StageCache(jar_sha)
        params = {
            "engine": engine,
            "jar_sha": jar_sha,
            "pipeline": PIPELINE_VERSION,
            "map_version": MAP_VERSION,
        }
        expected_key = cache.key("decompile-" + engine, params, tool_ids)
    key_match = bool(expected_key and meta.get("key") == expected_key)
    pipeline = raw.get("pipeline")
    map_version = raw.get("map_version")
    current = bool(raw) and key_match and int(pipeline or 0) == PIPELINE_VERSION

    verify = raw.get("verify") if isinstance(raw.get("verify"), dict) else {}
    norm_summary = raw.get("normalize") if isinstance(raw.get("normalize"), dict) else {}
    files = int(raw.get("files") or 0)
    norm_files = int(raw.get("norm_files") or norm_summary.get("files") or norm.get("files") or 0)
    clean = int(verify.get("clean_files") or 0)
    bad = int(verify.get("source_error_files") or 0)
    invalid = int(verify.get("name_invalid_files") or 0)
    ratio = verify.get("source_clean_ratio")
    verified = bool(
        verify.get("helper") is True
        and verify.get("compiler")
        and "compilable_files" in verify
        and isinstance(ratio, (int, float))
    )
    map_ok = bool(
        norm.get("map_version") == MAP_VERSION
        and (cache_base / ("normalize-" + engine) / "map.json").is_file()
        and (cache_base / ("normalize-" + engine) / "src").is_dir()
    )

    state = "pending"
    if raw:
        state = "done" if current else "stale"
    if not raw and (raw_slot.is_dir() or norm_slot.is_dir()):
        state = (
            "running"
            if _age(raw_slot if raw_slot.is_dir() else norm_slot) < ACTIVE_WINDOW
            else "partial"
        )
    if norm and not raw:
        state = "normalized"
    if norm_slot.is_dir() and not norm and _age(norm_slot) < ACTIVE_WINDOW:
        state = "running"
    if raw.get("ran") is False:
        state = "skipped"
    return {
        "engine": engine,
        "label": decompile.ENGINE_LABELS.get(engine, engine),
        "state": state,
        "current": current,
        "pipeline": pipeline,
        "map_version": map_version,
        "files": files,
        "norm_files": norm_files,
        "clean": clean,
        "errors": bad,
        "name_invalid": invalid,
        "ratio": ratio,
        "verified": verified,
        "map_ok": map_ok,
        "compiler": verify.get("compiler"),
        "helper": verify.get("helper"),
        "seconds": raw.get("seconds") or norm.get("seconds"),
        "raw_seconds": raw.get("seconds"),
        "norm_seconds": norm.get("seconds"),
        "cached": bool(raw.get("cached")),
        "skip_reason": raw.get("error") if raw.get("ran") is False else None,
        "by_key": raw.get("by_key") or {},
    }


def build_status(target_id: Optional[str] = None) -> dict[str, Any]:
    now = time.time()
    targets = discover_targets()
    if not targets:
        return {
            "updated": now,
            "updated_iso": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
            "targets": [],
            "gates": [],
            "jobs": [],
            "engines": [],
            "events": progress.read_events(80),
            "overall": {"grade": "F", "score": 0, "weakest": []},
            "metrics": {},
            "live": False,
        }
    chosen = None
    if target_id:
        chosen = next(
            (t for t in targets if t["id"] == target_id or t["sha256"] == target_id),
            None,
        )
    if chosen is None:
        chosen = next((t for t in targets if t["id"].startswith("6e142fade")), targets[0])

    run_dir = paths.RUNS_ROOT / chosen["id"]
    cache_base = paths.jar_cache_dir(chosen["sha256"]) if chosen.get("sha256") else Path()
    fp = _read(run_dir / "fingerprint.json", {}) or {}
    decomp = _read(run_dir / "decompile.json", {}) or {}
    verify_doc = _read(run_dir / "verify.json", {}) or {}

    tool_ids = paths.tool_versions(paths.resolve_tools())
    engines = [
        _engine_state(engine, cache_base, chosen.get("sha256", ""), tool_ids)
        for engine in decompile.ENGINES
    ]
    stages: list[dict[str, Any]] = []
    if cache_base.is_dir():
        for slot in sorted(cache_base.iterdir()):
            if slot.is_dir():
                stages.append(_stage_record(slot))

    chosen_counts = decomp.get("chosen") if isinstance(decomp.get("chosen"), dict) else {}
    merged = decomp.get("merged") if isinstance(decomp.get("merged"), dict) else {}
    merged_verify = merged.get("verify") if isinstance(merged.get("verify"), dict) else {}
    unresolved = int(decomp.get("unresolved_classes") or 0)
    merged_files = int(merged.get("files") or 0)
    merged_ratio = merged_verify.get("source_clean_ratio")
    merged_invalid = int(merged_verify.get("name_invalid_files") or 0)

    norm_slots = [s for s in stages if s["stage"].startswith("normalize-")]
    norm_done = [s for s in norm_slots if s["summary"].get("files")]
    done_n = sum(1 for e in engines if e["state"] == "done")
    decomp_stale = [e for e in engines if e["state"] == "stale"]
    any_running = any(e["state"] == "running" for e in engines) or any(
        s["state"] == "running" for s in stages
    )
    ready_engines = [
        e for e in engines if e["current"] and e["norm_files"] > 0 and e["verified"] and e["map_ok"]
    ]
    selftest = _selftest_state()
    tests_state = selftest["tests"]
    cli_tests = selftest["cli_tests"]
    unpack_tests = selftest.get("unpack_tests") or {}
    mcp_tests = selftest.get("mcp_tests") or {}
    updater_tests = selftest.get("updater_tests") or {}
    rust_tests = selftest.get("rust_tests") or {}
    patch_tests = selftest.get("patch_tests") or {}
    mcp_probe = selftest.get("mcp_probe") or {}
    updater_probe = selftest.get("updater_probe") or {}
    rust_probe = selftest.get("rust_probe") or {}
    patch_probe = selftest.get("patch_probe") or {}
    driver_state = selftest["driver"]

    # ── gate grades from real evidence ────────────────────────────────
    grades: dict[str, tuple[str, int, str]] = {}

    # tests gate: live pytest run, cached by source mtimes
    t_pass = int(tests_state.get("passed") or 0)
    t_bad = int(tests_state.get("failed") or 0) + int(tests_state.get("errors") or 0)
    if tests_state.get("ok") and t_pass >= 20 and t_bad == 0:
        grades["tests"] = (
            "A",
            95,
            f"pytest {t_pass} passed in {tests_state.get('seconds')}s",
        )
    elif tests_state.get("ok") and t_pass >= 8:
        grades["tests"] = (
            "B",
            84,
            f"pytest {t_pass} passed in {tests_state.get('seconds')}s",
        )
    elif tests_state.get("ok") and t_pass > 0:
        grades["tests"] = (
            "C",
            72,
            f"pytest {t_pass} passed in {tests_state.get('seconds')}s",
        )
    else:
        grades["tests"] = (
            "F",
            20,
            f"pytest rc {tests_state.get('rc')} · {str(tests_state.get('summary', ''))[:120]}",
        )

    # driver_core: direct CLI contract probes + test_cli
    d_pass = int(driver_state.get("passed") or 0)
    d_total = int(driver_state.get("total") or 0)
    c_pass = int(cli_tests.get("passed") or 0)
    cli_ok = bool(cli_tests.get("ok")) and int(cli_tests.get("failed") or 0) == 0
    driver_basis = f"CLI contract {d_pass}/{d_total} probes · test_cli {c_pass} passed"
    if d_total and d_pass == d_total and cli_ok and c_pass >= 5:
        grades["driver_core"] = ("A", 95, driver_basis)
    elif d_total and d_pass >= 3 and cli_ok:
        grades["driver_core"] = ("B", 84, driver_basis)
    elif d_pass >= 2:
        grades["driver_core"] = ("C", 72, driver_basis)
    else:
        grades["driver_core"] = ("F", 20, driver_basis)

    # fingerprint engine: structure metrics + target verdict
    fverdict = fp.get("verdict") if isinstance(fp.get("verdict"), dict) else {}
    structure = fp.get("structure") if isinstance(fp.get("structure"), dict) else {}
    family = fverdict.get("family")
    fconf = float(fverdict.get("confidence") or 0)
    if fp and structure and int(structure.get("classes") or 0) > 0 and family:
        if family != "unmarked":
            grades["fingerprint_engine"] = (
                "A",
                95,
                f"{family} {fconf:.2f} · structure on {structure.get('classes')} classes",
            )
        else:
            grades["fingerprint_engine"] = (
                "A",
                92,
                f"unmarked {fconf:.2f} · structure on {structure.get('classes')} classes",
            )
    elif fp and fverdict:
        grades["fingerprint_engine"] = (
            "B",
            82,
            f"verdict {family or '?'} without structure metrics",
        )
    else:
        grades["fingerprint_engine"] = ("F", 10, "no fingerprint artifact")

    # corpus benchmark: measured detections, structural metrics, current runs
    corpus_bench = _read(paths.WORK / "corpus_benchmark.json", None)
    families = (
        corpus_bench.get("families")
        if isinstance(corpus_bench, dict) and isinstance(corpus_bench.get("families"), dict)
        else {}
    )
    fam_total = len(families)
    matched = sum(
        1
        for rec in families.values()
        if isinstance(rec, dict)
        and rec.get("expected")
        and rec.get("actual") == rec.get("expected")
    )
    structural = sum(
        1
        for rec in families.values()
        if isinstance(rec, dict) and isinstance(rec.get("structure"), dict)
    )
    fam_runs = sum(
        1
        for rec in families.values()
        if isinstance(rec, dict)
        and rec.get("pipeline") == PIPELINE_VERSION
        and str(rec.get("map_version")) == MAP_VERSION
        and isinstance(rec.get("merged"), dict)
        and rec["merged"].get("source_clean_ratio") is not None
    )
    if fam_total and matched == fam_total and structural == fam_total and fam_total >= 3:
        grades["fingerprint_rules"] = (
            "A",
            96,
            f"{matched}/{fam_total} expected families recognised · "
            f"structure on {structural}/{fam_total}",
        )
    elif fam_total and matched >= 2:
        grades["fingerprint_rules"] = (
            "B",
            84,
            f"{matched}/{fam_total} families recognised",
        )
    elif fam_total and matched >= 1:
        grades["fingerprint_rules"] = (
            "C",
            72,
            f"{matched}/{fam_total} families recognised",
        )
    elif fam_total:
        grades["fingerprint_rules"] = (
            "F",
            20,
            f"0/{fam_total} families recognised",
        )
    else:
        grades["fingerprint_rules"] = ("F", 0, "no corpus benchmark artifact")

    if fam_total and matched == fam_total and fam_runs == fam_total:
        ratios = [
            float(rec["merged"]["source_clean_ratio"])
            for rec in families.values()
            if isinstance(rec, dict)
            and isinstance(rec.get("merged"), dict)
            and rec["merged"].get("source_clean_ratio") is not None
        ]
        worst = min(ratios) if ratios else 0.0
        grades["corpus"] = (
            "A",
            94 if worst >= 0.95 else 90,
            f"{matched}/{fam_total} families detected · {fam_runs}/{fam_total} runs "
            f"pipeline {PIPELINE_VERSION}/map {MAP_VERSION} · min merged {worst:.4g}",
        )
    elif fam_total and matched >= 2:
        grades["corpus"] = (
            "B",
            82,
            f"{matched}/{fam_total} families detected · {fam_runs}/{fam_total} current runs",
        )
    elif fam_total and matched >= 1:
        grades["corpus"] = (
            "C",
            70,
            f"{matched}/{fam_total} families detected",
        )
    else:
        grades["corpus"] = ("F", 10, "no measured corpus families")

    # normalize gate: merged verify after normalization + rewrite counts
    if merged_files and merged_verify:
        g, sc = _grade_ratio(merged_ratio, merged_invalid, 0)
        renamed_total = sum(int(s["summary"].get("renamed_files") or 0) for s in norm_slots)
        tokens_total = sum(int(s["summary"].get("tokens_rewritten") or 0) for s in norm_slots)
        grades["normalize"] = (
            g,
            sc,
            f"merged verify {merged_verify.get('clean_files', 0)}/"
            f"{merged_verify.get('compilable_files', 0)} clean · ratio {merged_ratio} · "
            f"{merged_invalid} name-invalid · {renamed_total} renamed / "
            f"{tokens_total} tokens across {len(norm_done)} trees",
        )
    elif norm_done:
        frac = len(norm_done) / max(1, len(decompile.ENGINES))
        nfiles = sum(int(s["summary"].get("files") or 0) for s in norm_done)
        grades["normalize"] = (
            "D",
            round(40 + 25 * frac),
            f"{len(norm_done)}/{len(decompile.ENGINES)} normalized trees · "
            f"{nfiles} files · no merged verify",
        )
    elif any_running:
        grades["normalize"] = ("F", 25, "normalize running")
    else:
        grades["normalize"] = ("F", 10, "no normalize slot")

    # decompile cascade: all engines current, normalized, verified with helper
    ready_n = len(ready_engines)
    engine_total = len(decompile.ENGINES)
    if ready_n == engine_total and done_n == engine_total:
        grades["decompile_cascade"] = (
            "A",
            95,
            f"{ready_n}/{engine_total} engines current · pipeline {PIPELINE_VERSION}/"
            f"map {MAP_VERSION} · normalized + verified",
        )
    elif ready_n >= 2:
        grades["decompile_cascade"] = (
            "B",
            84,
            f"{ready_n}/{engine_total} engines normalized + verified current",
        )
    elif ready_n == 1:
        grades["decompile_cascade"] = (
            "C",
            72,
            f"1/{engine_total} engine normalized + verified current",
        )
    elif decomp_stale or (done_n and ready_n == 0):
        grades["decompile_cascade"] = (
            "D",
            48,
            "cached engines predate current toolset/pipeline",
        )
    else:
        grades["decompile_cascade"] = ("F", 20, "no current engine slots")

    # merge gate: coverage of jar classes + merged source clean ratio
    jar_classes = int(decomp.get("jar_classes") or 0)
    coverage = (merged_files / jar_classes) if jar_classes else None
    decomp_current = (
        decomp.get("pipeline") == PIPELINE_VERSION
        and str(decomp.get("map_version")) == MAP_VERSION
        and str(decomp.get("toolset") or "") == paths.TOOLSET_VERSION
    )
    if merged_files and merged_verify and decomp_current:
        base_g, base_sc = _grade_ratio(merged_ratio, merged_invalid, 0)
        cov_text = (
            f"{merged_files}/{jar_classes} classes" if jar_classes else f"{merged_files} classes"
        )
        if base_g == "A" and (coverage is None or coverage >= 0.995):
            if unresolved == 0 and (coverage is None or coverage >= 0.999):
                grades["merge"] = (
                    "A",
                    96,
                    f"{cov_text} covered · {merged_ratio} clean · 0 unresolved",
                )
            else:
                grades["merge"] = (
                    "A",
                    92,
                    f"{cov_text} covered · {merged_ratio} clean · {unresolved} unresolved",
                )
        elif base_g in ("A", "B"):
            grades["merge"] = (
                "B",
                84,
                f"{cov_text} covered · {merged_ratio} clean · {unresolved} unresolved",
            )
        else:
            grades["merge"] = (
                base_g,
                base_sc,
                f"{cov_text} covered · {merged_ratio} clean · {unresolved} unresolved",
            )
    elif merged_files:
        grades["merge"] = (
            "D",
            55,
            "merge report predates current pipeline/map version",
        )
    else:
        grades["merge"] = ("F", 20, "no merged source tree")

    # verify gate: javac partition evidence + helper diagnostics + tests
    verify_source = (
        merged_verify
        if merged_verify and merged_verify.get("files")
        else (verify_doc.get("summary") if isinstance(verify_doc.get("summary"), dict) else {})
    )
    v_keys = (
        "files",
        "compilable_files",
        "clean_files",
        "source_error_files",
        "name_invalid_files",
        "dependency_error_files",
    )
    partition_ok = bool(verify_source) and all(k in verify_source for k in v_keys)
    helper_ok = verify_source.get("helper") is True and bool(verify_source.get("compiler"))
    ratio_ok = isinstance(verify_source.get("source_clean_ratio"), (int, float))
    if partition_ok and helper_ok and ratio_ok and tests_state.get("ok"):
        compiler_name = Path(str(verify_source.get("compiler"))).name
        grades["verify"] = (
            "A",
            94,
            f"javac {compiler_name} · partition "
            f"{verify_source.get('clean_files')}/{verify_source.get('compilable_files')} clean"
            f" · {verify_source.get('source_error_files')} source errors · "
            f"{verify_source.get('name_invalid_files')} name-invalid · "
            f"{verify_source.get('dependency_error_files')} dependency errors",
        )
    elif partition_ok:
        grades["verify"] = (
            "B",
            84,
            "partition fields present · helper/compiler evidence missing",
        )
    elif verify_source:
        grades["verify"] = ("C", 72, "verify summary is incomplete")
    else:
        grades["verify"] = ("F", 10, "no verify artifact")

    # cache gate: every raw slot keyed to current toolset + pipeline + map
    raw_current = sum(1 for e in engines if e["current"])
    norm_ready = sum(1 for e in engines if e["current"] and e["map_ok"])
    if raw_current == engine_total and norm_ready == engine_total:
        grades["cache"] = (
            "A",
            94,
            f"{raw_current}/{engine_total} raw slots match current key · "
            f"{norm_ready}/{engine_total} normalize maps · toolset {paths.TOOLSET_VERSION}",
        )
    elif raw_current:
        grades["cache"] = (
            "B",
            82,
            f"{raw_current}/{engine_total} raw slots current · "
            f"{norm_ready}/{engine_total} normalize maps",
        )
    elif stages:
        grades["cache"] = (
            "D",
            50,
            f"{len(stages)} slots on disk but none match current key",
        )
    else:
        grades["cache"] = ("F", 10, "no cache slots")

    # run gate: end-to-end run artifacts for corpus + target, pipeline current
    if (
        decomp_current
        and chosen_counts
        and merged_files > 0
        and merged_verify.get("source_clean_ratio") is not None
        and fam_total > 0
        and fam_runs == fam_total
        and tests_state.get("ok")
    ):
        grades["run"] = (
            "A",
            92,
            f"run artifacts current for {fam_runs}/{fam_total} corpus jars · "
            f"pipeline {PIPELINE_VERSION}/map {MAP_VERSION} · merged {merged_files} "
            f"files {merged_ratio}",
        )
    elif decomp_current and merged_files:
        grades["run"] = (
            "B",
            84,
            f"decompile artifact current · run artifacts {fam_runs}/{fam_total}",
        )
    elif decomp.get("pipeline"):
        grades["run"] = (
            "D",
            55,
            "run artifact predates current pipeline/map version",
        )
    else:
        grades["run"] = ("F", 20, "no run artifact")

    # unpack/deobf gate: current unpack report for target + corpus, stage tests
    unpack_version = getattr(unpack_stage, "UNPACK_VERSION", "")
    unpack_report = _read(run_dir / "unpack.json", {}) or {}
    if not isinstance(unpack_report, dict):
        unpack_report = {}
    unpack_current = bool(
        unpack_report.get("stage") == "unpack"
        and unpack_report.get("unpack_version") == unpack_version
        and (not chosen.get("sha256") or unpack_report.get("sha256") == chosen.get("sha256"))
    )
    unpack_verdict = (
        unpack_report.get("verdict") if isinstance(unpack_report.get("verdict"), dict) else {}
    )
    unpack_archive = (
        unpack_report.get("archive") if isinstance(unpack_report.get("archive"), dict) else {}
    )
    unpack_signals = (
        unpack_report.get("signals") if isinstance(unpack_report.get("signals"), list) else []
    )
    unpack_loader = str(unpack_verdict.get("loader") or "")
    unpack_conf = float(unpack_verdict.get("confidence") or 0)
    extracted_n = (
        len(unpack_report.get("extracted") or [])
        if isinstance(unpack_report.get("extracted"), list)
        else 0
    )
    unpack_tests_ok = bool(unpack_tests.get("ok")) and int(unpack_tests.get("passed") or 0) >= 7
    unpack_corpus_shas: set[str] = set()
    if paths.RUNS_ROOT.is_dir():
        for other in paths.RUNS_ROOT.iterdir():
            if not other.is_dir():
                continue
            rep = _read(other / "unpack.json", {}) or {}
            if (
                isinstance(rep, dict)
                and rep.get("stage") == "unpack"
                and rep.get("unpack_version") == unpack_version
                and rep.get("sha256")
                and isinstance(rep.get("verdict"), dict)
                and rep["verdict"].get("loader")
            ):
                unpack_corpus_shas.add(str(rep["sha256"]))
    unpack_corpus_n = len(unpack_corpus_shas) - (1 if unpack_current else 0)
    unpack_basis = (
        f"loader {unpack_loader or 'none'} {unpack_conf:.2f} · "
        f"{len(unpack_signals)} signals · "
        f"{unpack_archive.get('classes', 0)} classes / "
        f"{unpack_archive.get('entries', 0)} entries · "
        f"{extracted_n} extracted · corpus {max(0, unpack_corpus_n)} reports"
    )
    if (
        unpack_current
        and unpack_loader
        and unpack_signals
        and unpack_archive.get("classes") is not None
    ):
        if unpack_tests_ok and unpack_corpus_n >= 3:
            grades["unpack_deobf"] = (
                "A",
                95 if unpack_loader in ("encrypted-loader", "nested-loader") else 93,
                f"{unpack_basis} · unpack tests {unpack_tests.get('passed')} passed",
            )
        else:
            grades["unpack_deobf"] = (
                "B",
                85,
                f"{unpack_basis} · tests {int(unpack_tests.get('passed') or 0)} "
                f"passed · corpus {max(0, unpack_corpus_n)}",
            )
    elif unpack_current:
        grades["unpack_deobf"] = (
            "C",
            72,
            f"unpack report incomplete: {unpack_basis}",
        )
    elif unpack_report:
        grades["unpack_deobf"] = (
            "D",
            55,
            f"unpack report predates unpack version {unpack_version}",
        )
    else:
        grades["unpack_deobf"] = ("F", 10, "no unpack report")

    # ── Rust driver: built binary + real scans + parity tests ───────────
    rust_built = bool(rust_probe.get("built"))
    rust_scans = rust_probe.get("scans") if isinstance(rust_probe.get("scans"), list) else []
    rust_n = len(rust_scans)
    rust_ok_scans = sum(1 for s in rust_scans if isinstance(s, dict) and s.get("ok"))
    rust_parity = bool(rust_probe.get("parity_ok"))
    rust_t_pass = int(rust_tests.get("passed") or 0)
    rust_tests_ok = bool(rust_tests.get("ok")) and rust_t_pass >= 5
    rust_scan_summary = ", ".join(
        f"{s.get('name')}:{s.get('family')}/{s.get('classes')}c"
        for s in rust_scans
        if isinstance(s, dict)
    )
    rust_basis = (
        f"exe {rust_probe.get('exe_bytes', 0)} B · v{rust_probe.get('version', '?')} · "
        f"scans {rust_ok_scans}/{rust_n} ({rust_scan_summary or 'none'}) · "
        f"sha+family parity {'ok' if rust_parity else 'missing'} · "
        f"rust tests {rust_t_pass} passed"
    )
    if rust_built and rust_parity and rust_tests_ok:
        grades["rust_exe"] = ("A", 94, rust_basis)
    elif rust_built and (rust_probe.get("ok") or rust_tests_ok):
        grades["rust_exe"] = ("B", 85, rust_basis)
    elif rust_built:
        grades["rust_exe"] = ("C", 70, rust_basis)
    elif (HERE / "Cargo.toml").is_file():
        grades["rust_exe"] = (
            "D",
            50,
            "Rust sources present but no built binary under xtrax/target",
        )
    else:
        grades["rust_exe"] = ("F", 0, "no Rust driver artifact")

    # ── MCP server: stdio protocol probe + tests ───────────────────────
    mcp_present = (HERE / "xtraxlib" / "mcp.py").is_file()
    mcp_tools = int(mcp_probe.get("tools") or 0)
    mcp_t_pass = int(mcp_tests.get("passed") or 0)
    mcp_tests_ok = bool(mcp_tests.get("ok")) and mcp_t_pass >= 6
    mcp_probe_ok = bool(mcp_probe.get("ok")) and mcp_tools >= 10 and bool(mcp_probe.get("info_ok"))
    mcp_basis = (
        f"stdio {mcp_probe.get('protocol') or 'no reply'} · {mcp_tools} tools · "
        f"xtrax_info call {'ok' if mcp_probe.get('info_ok') else 'failed'} · "
        f"mcp tests {mcp_t_pass} passed"
    )
    if mcp_present and mcp_probe_ok and mcp_tests_ok:
        grades["mcp"] = ("A", 92, mcp_basis)
    elif mcp_present and (mcp_probe_ok or mcp_tests_ok):
        grades["mcp"] = ("B", 84, mcp_basis)
    elif mcp_present:
        grades["mcp"] = ("C", 65, f"xtraxlib/mcp.py present · {mcp_basis}")
    else:
        grades["mcp"] = ("F", 0, "no artifact: xtrax/xtraxlib/mcp.py")

    # ── Autoupdate: Ed25519 selftest + tests ───────────────────────────
    upd_present = (HERE / "xtraxlib" / "updater.py").is_file()
    upd_passed = int(updater_probe.get("passed") or 0)
    upd_total = int(updater_probe.get("total") or 0)
    upd_t_pass = int(updater_tests.get("passed") or 0)
    upd_tests_ok = bool(updater_tests.get("ok")) and upd_t_pass >= 6
    upd_probe_ok = bool(updater_probe.get("ok")) and upd_total >= 16
    upd_basis = (
        f"Ed25519 updater selftest {upd_passed}/{upd_total} · updater tests {upd_t_pass} passed"
    )
    if upd_present and upd_probe_ok and upd_tests_ok:
        grades["autoupdate"] = ("A", 92, upd_basis)
    elif upd_present and (upd_probe_ok or upd_tests_ok):
        grades["autoupdate"] = ("B", 84, upd_basis)
    elif upd_present:
        grades["autoupdate"] = ("C", 65, f"xtraxlib/updater.py present · {upd_basis}")
    else:
        grades["autoupdate"] = ("F", 0, "no artifact: xtrax/xtraxlib/updater.py")

    # ── Patch engine: real oracle jar + JVM run + report + tests ─────────
    patch_present = (HERE / "xtraxlib" / "patch.py").is_file()
    patch_version = getattr(patch_stage, "PATCH_VERSION", "")
    plain_jar = ROOT / "corpus" / "plain" / "sample.jar"
    plain_sha = sha256_file(plain_jar) if plain_jar.is_file() else ""
    patch_report = _read(paths.jar_work_dir(plain_sha) / "patch.json", {}) if plain_sha else {}
    if not isinstance(patch_report, dict):
        patch_report = {}
    p_applied = patch_report.get("applied")
    p_first = (
        p_applied[0]
        if isinstance(p_applied, list) and p_applied and isinstance(p_applied[0], dict)
        else {}
    )
    p_target = patch_probe.get("target") or {}
    p_art = patch_report.get("patched_jar")
    p_art_ok = bool(
        isinstance(p_art, str)
        and p_art
        and Path(p_art).is_file()
        and patch_report.get("patched_sha256")
        and sha256_file(Path(p_art)) == patch_report.get("patched_sha256")
    )
    patch_report_current = bool(
        patch_report.get("stage") == "patch"
        and patch_report.get("patch_version") == patch_version
        and patch_report.get("ok") is True
        and patch_report.get("sha256") == plain_sha
        and (patch_report.get("rules") or {}).get("sha256") == patch_probe.get("rules_sha256")
        and p_first.get("class") == "sample/License"
        and p_first.get("method") == "verify"
        and p_first.get("descriptor") == "()Z"
        and (p_first.get("original") or {}).get("code_hex") == p_target.get("orig_hex")
        and (p_first.get("patched") or {}).get("code_hex") == p_target.get("patched_hex")
        and patch_report.get("changed_entries") == ["sample/License.class"]
        and p_art_ok
    )
    patch_t_pass = int(patch_tests.get("passed") or 0)
    patch_tests_ok = bool(patch_tests.get("ok")) and patch_t_pass >= 10
    patch_engine_ok = bool(patch_probe.get("engine_ok")) and bool(patch_probe.get("ok"))
    patch_jvm_ok = bool(patch_probe.get("jvm_ok"))
    patch_oracle_ok = bool(patch_probe.get("oracle_ok"))
    patch_basis = (
        f"oracle {p_target.get('class')}.{p_target.get('method')}"
        f"{p_target.get('descriptor')} {p_target.get('orig_len')}B→"
        f"{len(p_target.get('patched_hex') or '') // 2}B · "
        f"JVM {'unlicensed→licensed' if patch_jvm_ok else 'verify/run failed'} · "
        f"report {'current' if patch_report_current else 'stale/missing'} · "
        f"patch tests {patch_t_pass} passed"
    )
    version_current = patch_version == patch_probe.get("patch_version")
    if (
        patch_present
        and version_current
        and patch_report_current
        and patch_engine_ok
        and patch_oracle_ok
        and patch_tests_ok
    ):
        grades["patch"] = ("A", 94, patch_basis)
    elif patch_present and (
        (patch_report_current and (patch_engine_ok or patch_tests_ok))
        or (patch_oracle_ok and patch_tests_ok)
        or patch_oracle_ok
    ):
        grades["patch"] = ("B", 86, patch_basis)
    elif patch_present and (patch_report or patch_probe.get("present")):
        grades["patch"] = ("C", 70, patch_basis)
    elif patch_present:
        grades["patch"] = (
            "D",
            55,
            "xtraxlib/patch.py present but no oracle probe/report evidence",
        )
    else:
        grades["patch"] = (
            "F",
            0,
            "no artifact: xtrax/xtraxlib/patch.py (patch rule engine)",
        )

    # ── job checklist ─────────────────────────────────────────────────
    rules_ok = bool(
        fam_total and matched == fam_total and structural == fam_total and fam_total >= 3
    )
    fallback_total = int(decomp.get("jar_classes") or 0)
    resolved_n = max(0, fallback_total - unresolved) if fallback_total else 0
    fallback_cov = (resolved_n / fallback_total) if fallback_total else 0.0
    fallback_done = (
        decomp_current and bool(chosen_counts) and fallback_total > 0 and fallback_cov >= 0.995
    )
    chosen_summary = "+".join(f"{eng}:{count}" for eng, count in chosen_counts.items() if count)
    rename_checks = [
        (HERE / "xtrax.py").is_file(),
        (HERE / "xtraxlib").is_dir(),
        (ROOT / "xtrax.cmd").is_file(),
        not (ROOT / "mt.py").exists(),
        not (ROOT / "mtlib").is_dir(),
    ]
    rename_pass = sum(1 for ok in rename_checks if ok)
    rename_done = rename_pass == len(rename_checks)
    jobs = [
        {
            "id": "normalize",
            "title": "Normalize stage",
            "state": "done"
            if (grades["normalize"][0] in ("A", "B") and decomp_current)
            else ("active" if norm_done or any_running else "pending"),
            "progress": 1.0
            if (grades["normalize"][0] in ("A", "B") and decomp_current)
            else min(0.9, len(norm_done) / 4 * 0.8 + (0.1 if norm_done else 0)),
            "note": grades["normalize"][2],
        },
        {
            "id": "fallback",
            "title": "Per-class fallback",
            "state": "done"
            if fallback_done
            else ("active" if decomp.get("pipeline") else "pending"),
            "progress": 1.0
            if fallback_done
            else round(min(0.99, fallback_cov), 3)
            if fallback_total
            else 0.0,
            "note": f"{chosen_summary} · {resolved_n}/{fallback_total} covered · "
            f"{unresolved} unresolved"
            if chosen_counts
            else "Waiting on normalized engines",
        },
        {
            "id": "fingerprint",
            "title": "Structural fingerprint detectors",
            "state": "done" if rules_ok else ("active" if corpus_bench else "pending"),
            "progress": 1.0 if rules_ok else round(matched / fam_total, 3) if fam_total else 0.0,
            "note": grades["fingerprint_rules"][2],
        },
        {
            "id": "corpus",
            "title": "Corpus benchmark",
            "state": "done"
            if (fam_total and matched == fam_total and fam_runs == fam_total)
            else ("active" if corpus_bench else "pending"),
            "progress": 1.0
            if (fam_total and matched == fam_total and fam_runs == fam_total)
            else round((matched + fam_runs) / (2 * fam_total), 3)
            if fam_total
            else 0.0,
            "note": grades["corpus"][2],
        },
        {
            "id": "rename",
            "title": "Rename mt → xtrax",
            "state": "done" if rename_done else "active",
            "progress": round(rename_pass / len(rename_checks), 2),
            "note": f"{rename_pass}/{len(rename_checks)} rename evidence checks",
        },
        {
            "id": "rust",
            "title": "Rust xtrax.exe",
            "state": "done"
            if (grades["rust_exe"][0] in ("A", "B") and rust_built)
            else ("active" if (rust_built or (HERE / "Cargo.toml").is_file()) else "pending"),
            "progress": 1.0
            if (grades["rust_exe"][0] in ("A", "B") and rust_built)
            else (0.85 if rust_built else (0.4 if (HERE / "Cargo.toml").is_file() else 0.0)),
            "note": grades["rust_exe"][2],
        },
        {
            "id": "unpack",
            "title": "Unpack / deobf stage",
            "state": "done"
            if (grades["unpack_deobf"][0] in ("A", "B") and unpack_current)
            else ("active" if unpack_report else "pending"),
            "progress": 1.0
            if (grades["unpack_deobf"][0] in ("A", "B") and unpack_current)
            else (0.8 if unpack_current else (0.4 if unpack_report else 0.0)),
            "note": grades["unpack_deobf"][2],
        },
        {
            "id": "patch",
            "title": "Patch engine + oracle",
            "state": "done"
            if grades["patch"][0] in ("A", "B")
            else ("active" if patch_present else "pending"),
            "progress": 1.0
            if grades["patch"][0] in ("A", "B")
            else (0.7 if patch_present else 0.0),
            "note": grades["patch"][2],
        },
        {
            "id": "mcp",
            "title": "MCP server",
            "state": "done"
            if grades["mcp"][0] in ("A", "B")
            else ("active" if mcp_present else "pending"),
            "progress": 1.0 if grades["mcp"][0] in ("A", "B") else (0.7 if mcp_present else 0.0),
            "note": grades["mcp"][2],
        },
        {
            "id": "autoupdate",
            "title": "Autoupdate",
            "state": "done"
            if grades["autoupdate"][0] in ("A", "B")
            else ("active" if upd_present else "pending"),
            "progress": 1.0
            if grades["autoupdate"][0] in ("A", "B")
            else (0.7 if upd_present else 0.0),
            "note": grades["autoupdate"][2],
        },
        {
            "id": "dashboard",
            "title": "Live progress dashboard",
            "state": "done",
            "progress": 1.0,
            "note": f"Serving /api/status · {t_pass} tests · {d_pass}/{d_total} CLI probes",
        },
    ]

    # ── weighted score / overall grade ────────────────────────────────
    weights = {
        "driver_core": 2,
        "fingerprint_engine": 1.5,
        "fingerprint_rules": 1.5,
        "normalize": 2,
        "decompile_cascade": 2,
        "merge": 1.5,
        "verify": 2,
        "cache": 1,
        "run": 1,
        "unpack_deobf": 1,
        "patch": 1,
        "corpus": 1,
        "rust_exe": 1,
        "mcp": 0.5,
        "autoupdate": 0.5,
        "tests": 1,
    }
    total_w = sum(weights.values())
    score = round(sum(grades[gid][1] * weights.get(gid, 1) for gid in grades) / total_w, 1)
    core_ids = [
        "driver_core",
        "fingerprint_engine",
        "fingerprint_rules",
        "normalize",
        "decompile_cascade",
        "merge",
        "verify",
        "cache",
        "run",
        "corpus",
        "tests",
    ]
    core_score = round(
        sum(grades[gid][1] * weights.get(gid, 1) for gid in core_ids)
        / sum(weights.get(gid, 1) for gid in core_ids),
        1,
    )
    weakest = sorted((grades[gid][1], gid, grades[gid][2]) for gid in grades)[:4]
    overall_grade = (
        "A"
        if score >= 90
        else "B"
        if score >= 80
        else "C"
        if score >= 70
        else "D"
        if score >= 60
        else "F"
    )
    core_grade = (
        "A"
        if core_score >= 90
        else "B"
        if core_score >= 80
        else "C"
        if core_score >= 70
        else "D"
        if core_score >= 60
        else "F"
    )

    gate_rows = []
    for gid, name, _base, note in GATES:
        grade, sc, basis = grades[gid]
        gate_rows.append(
            {
                "id": gid,
                "name": name,
                "grade": grade,
                "score": sc,
                "note": note,
                "basis": basis,
            }
        )

    events = progress.read_events(100)
    if not events:
        events = _events_from_stages(stages)
    live = any_running or (bool(events) and now - float(events[-1].get("ts") or 0) < 12)

    metrics = {
        "classes": chosen["classes"],
        "jar": chosen["name"],
        "size": chosen.get("size_human"),
        "family": chosen.get("family"),
        "confidence": chosen.get("confidence"),
        "normalized_trees": len(norm_done),
        "engines_current": done_n,
        "engines_ready": ready_n,
        "merged_files": merged_files,
        "unresolved": unresolved,
        "merged_ratio": merged_ratio,
        "name_invalid": merged_invalid,
        "cache_stages": len(stages),
        "score": score,
        "core_score": core_score,
        "stage_count": len(decompile.ENGINES),
        "active": any_running,
        "tests_passed": t_pass,
        "tests_seconds": tests_state.get("seconds"),
        "cli_probes": f"{d_pass}/{d_total}",
        "corpus_families": f"{matched}/{fam_total}",
        "structure_classes": structure.get("classes"),
    }

    return {
        "updated": now,
        "updated_iso": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
        "target": chosen,
        "targets": targets,
        "gates": gate_rows,
        "jobs": jobs,
        "engines": engines,
        "stages": stages,
        "events": events,
        "overall": {
            "grade": overall_grade,
            "score": score,
            "core_grade": core_grade,
            "core_score": core_score,
            "weakest": [{"grade": g, "id": i, "basis": b} for g, i, b in weakest],
        },
        "metrics": metrics,
        "live": live,
        "versions": {
            "driver": paths.DRIVER_VERSION,
            "toolset": paths.TOOLSET_VERSION,
            "pipeline": PIPELINE_VERSION,
            "normalize_map": MAP_VERSION,
        },
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "xtrax-progress"

    def log_message(self, fmt: str, *args: Any) -> None:  # quiet by default
        if os.environ.get("XTRAX_PROGRESS_LOG"):
            super().log_message(fmt, *args)

    def _send(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html", "/progress.html"):
            try:
                body = HTML_PATH.read_bytes()
            except OSError:
                self._send(500, b"progress.html missing", "text/plain; charset=utf-8")
                return
            self._send(200, body, "text/html; charset=utf-8")
            return
        if parsed.path == "/api/status":
            query = parse_qs(parsed.query)
            target = (query.get("target") or [None])[0]
            try:
                payload = build_status(target)
            except Exception as exc:  # noqa: BLE001 - keep the page alive
                payload = {
                    "updated": time.time(),
                    "error": f"{type(exc).__name__}: {exc}",
                    "gates": [],
                    "jobs": [],
                    "engines": [],
                    "events": [],
                    "overall": {"grade": "F", "score": 0, "weakest": []},
                    "metrics": {},
                    "live": False,
                }
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send(200, body, "application/json; charset=utf-8")
            return
        self._send(404, b"not found", "text/plain; charset=utf-8")


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="xtrax-progress")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--open", action="store_true", help="open the dashboard in a browser")
    args = parser.parse_args(argv)
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    url = f"http://{args.host}:{args.port}/"
    print(f"xtrax progress: {url}", flush=True)
    if args.open:
        try:
            webbrowser.open(url)
        except Exception:  # noqa: BLE001
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
