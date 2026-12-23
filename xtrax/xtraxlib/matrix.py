"""Coverage matrix harness for xtrax.

Reads a manifest of jar fixtures and explicit expectations, runs the requested
pipeline stages through the real CLI (one JSON document per stage), records
factual outcomes, and writes a JSON report. Nothing is graded by hand.

Manifest schema (``version`` 1)
-------------------------------
::

    {
      "version": 1,
      "fixtures": [
        {
          "id": "plain-sample",
          "path": "corpus/plain/sample.jar",
          "sha256": "<optional expected digest>",
          "expect": [
            {"stage": "scan", "path": "verdict.family", "equals": "unmarked"},
            {"stage": "scan", "path": "archive.classes", "min": 1}
          ]
        }
      ]
    }

``path`` is resolved relative to the repository root unless absolute.
``sha256`` is optional; when present a mismatch fails the fixture.
Each ``expect`` entry names a stage (``scan``, ``unpack``, ``decompile``,
``normalize``, ``verify``), a dotted ``path`` into that stage's result, and
exactly one operator:

``equals`` / ``not_equals``
    Strict equality (booleans compare only with booleans).
``contains``
    Membership in a list, string or mapping.
``min`` / ``max``
    Numeric lower / upper bound (inclusive).
``exists``
    Whether the dotted path resolves at all (boolean expected).

Stages are run in pipeline order. ``normalize`` and ``verify`` depend on
``decompile`` having run, so ``decompile`` is added automatically when either
is referenced; unrelated stages are not run.

Usage::

    python -m xtraxlib.matrix --manifest corpus/matrix/manifest.json \
        --out work/matrix/report.json

    python xtrax/xtraxlib/matrix.py --manifest corpus/matrix/manifest.json

Exit code 0 when every fixture passes, 1 when any fixture fails or is missing
(or the manifest is invalid).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Optional

XTRAX_DIR = Path(__file__).resolve().parent.parent
ROOT = XTRAX_DIR.parent
ENTRY = XTRAX_DIR / "xtrax.py"
DEFAULT_MANIFEST = ROOT / "corpus" / "matrix" / "manifest.json"
DEFAULT_OUT = ROOT / "work" / "matrix" / "report.json"

STAGE_ORDER = ("scan", "unpack", "decompile", "normalize", "verify")
STAGE_DEPS: dict[str, tuple[str, ...]] = {
    "scan": (),
    "unpack": (),
    "decompile": (),
    "normalize": ("decompile",),
    "verify": ("decompile",),
}
OPERATORS = ("equals", "not_equals", "contains", "min", "max", "exists")
STAGE_TIMEOUT = 1800
STDERR_TAIL = 2000


class ManifestError(ValueError):
    """Raised when a coverage manifest is malformed."""


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def dotted_get(obj: Any, path: str) -> tuple[bool, Any]:
    """Walk a dotted path through dicts/lists. Returns (found, value)."""
    if path == "":
        return True, obj
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict):
            if part not in cur:
                return False, None
            cur = cur[part]
        elif isinstance(cur, list):
            try:
                index = int(part)
            except ValueError:
                return False, None
            if index < 0 or index >= len(cur):
                return False, None
            cur = cur[index]
        else:
            return False, None
    return True, cur


def validate_manifest(doc: Any) -> list[dict[str, Any]]:
    """Validate a manifest document and return normalized fixture entries."""
    if not isinstance(doc, dict):
        raise ManifestError("manifest must be a JSON object")
    if doc.get("version") != 1:
        raise ManifestError(f"manifest version must be 1, got {doc.get('version')!r}")
    raw_fixtures = doc.get("fixtures")
    if not isinstance(raw_fixtures, list) or not raw_fixtures:
        raise ManifestError("manifest fixtures must be a non-empty list")

    seen_ids: set[str] = set()
    fixtures: list[dict[str, Any]] = []
    for index, raw in enumerate(raw_fixtures):
        where = f"fixtures[{index}]"
        if not isinstance(raw, dict):
            raise ManifestError(f"{where} must be an object")
        fid = raw.get("id")
        if not isinstance(fid, str) or not fid:
            raise ManifestError(f"{where}.id must be a non-empty string")
        if fid in seen_ids:
            raise ManifestError(f"duplicate fixture id {fid!r}")
        seen_ids.add(fid)
        path = raw.get("path")
        if not isinstance(path, str) or not path:
            raise ManifestError(f"{where}.path must be a non-empty string")
        sha = raw.get("sha256")
        if sha is not None and (not isinstance(sha, str) or len(sha) != 64):
            raise ManifestError(f"{where}.sha256 must be a 64-character hex string")
        raw_expect = raw.get("expect")
        if not isinstance(raw_expect, list) or not raw_expect:
            raise ManifestError(f"{where}.expect must be a non-empty list")
        expect: list[dict[str, Any]] = []
        for j, item in enumerate(raw_expect):
            ew = f"{where}.expect[{j}]"
            if not isinstance(item, dict):
                raise ManifestError(f"{ew} must be an object")
            stage = item.get("stage")
            if stage not in STAGE_ORDER:
                raise ManifestError(f"{ew}.stage must be one of {', '.join(STAGE_ORDER)}")
            epath = item.get("path")
            if not isinstance(epath, str) or not epath:
                raise ManifestError(f"{ew}.path must be a non-empty string")
            ops = [name for name in OPERATORS if name in item]
            if len(ops) != 1:
                raise ManifestError(
                    f"{ew} must contain exactly one operator from {', '.join(OPERATORS)}"
                )
            extra = set(item) - {"stage", "path", *OPERATORS}
            if extra:
                raise ManifestError(f"{ew} has unknown keys: {', '.join(sorted(extra))}")
            expect.append(dict(item))
        fixtures.append(
            {
                "id": fid,
                "path": path,
                "sha256": sha,
                "expect": expect,
            }
        )
    return fixtures


def required_stages(expectations: list[dict[str, Any]]) -> list[str]:
    """Stages to run in pipeline order, including dependency stages."""
    needed = {item["stage"] for item in expectations}
    changed = True
    while changed:
        changed = False
        for stage in list(needed):
            for dep in STAGE_DEPS[stage]:
                if dep not in needed:
                    needed.add(dep)
                    changed = True
    return [stage for stage in STAGE_ORDER if stage in needed]


def _strict_equals(actual: Any, expected: Any) -> bool:
    if isinstance(actual, bool) or isinstance(expected, bool):
        return isinstance(actual, bool) and isinstance(expected, bool) and actual == expected
    return actual == expected


def check_expectation(payloads: dict[str, Any], expectation: dict[str, Any]) -> dict[str, Any]:
    """Evaluate one expectation against stage payloads."""
    stage = expectation["stage"]
    path = expectation["path"]
    op = next(name for name in OPERATORS if name in expectation)
    expected = expectation[op]
    check: dict[str, Any] = {
        "stage": stage,
        "path": path,
        "operator": op,
        "expected": expected,
        "actual": None,
        "pass": False,
    }
    if stage not in payloads:
        check["error"] = "stage did not produce a result"
        return check
    found, actual = dotted_get(payloads[stage], path)
    if op == "exists":
        check["actual"] = found
        check["pass"] = found == expected
        return check
    if not found:
        check["error"] = "path not found"
        return check
    check["actual"] = actual
    if op == "equals":
        check["pass"] = _strict_equals(actual, expected)
    elif op == "not_equals":
        check["pass"] = not _strict_equals(actual, expected)
    elif op == "contains":
        try:
            check["pass"] = expected in actual
        except TypeError:
            check["error"] = "actual value is not a container"
    elif op == "min":
        check["pass"] = _is_number(actual) and _is_number(expected) and actual >= expected
        if not check["pass"] and not _is_number(actual):
            check["error"] = "actual value is not numeric"
    elif op == "max":
        check["pass"] = _is_number(actual) and _is_number(expected) and actual <= expected
        if not check["pass"] and not _is_number(actual):
            check["error"] = "actual value is not numeric"
    return check


def run_stage(stage: str, jar: Path, entry: Path = ENTRY) -> dict[str, Any]:
    """Run one stage through the CLI and return its payload plus metadata."""
    started = time.monotonic()
    argv = [sys.executable, "-X", "utf8", str(entry), stage, str(jar)]
    try:
        proc = subprocess.run(
            argv,
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=STAGE_TIMEOUT,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "payload": None,
            "exit_code": None,
            "seconds": round(time.monotonic() - started, 3),
            "error": f"could not run stage: {exc}",
            "stderr_tail": "",
        }
    seconds = round(time.monotonic() - started, 3)
    try:
        payload = json.loads(proc.stdout)
        if not isinstance(payload, dict):
            raise ValueError("stdout JSON is not an object")
    except (ValueError, json.JSONDecodeError) as exc:
        return {
            "payload": None,
            "exit_code": proc.returncode,
            "seconds": seconds,
            "error": f"invalid JSON from stage: {exc}",
            "stderr_tail": proc.stderr[-STDERR_TAIL:],
        }
    return {
        "payload": payload,
        "exit_code": proc.returncode,
        "seconds": seconds,
        "error": None,
        "stderr_tail": proc.stderr[-STDERR_TAIL:],
    }


def _dotted(obj: Any, path: str, default: Any = None) -> Any:
    found, value = dotted_get(obj, path)
    return value if found else default


def extract_facts(
    payloads: dict[str, Any], stage_records: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    """Collect a compact set of factual stage outcomes for the report."""
    facts: dict[str, Any] = {}
    if "scan" in stage_records:
        scan = payloads.get("scan") or {}
        facts["scan"] = {
            "ok": stage_records["scan"].get("exit_code") == 0
            and scan.get("stage") == "fingerprint",
            "family": _dotted(scan, "verdict.family"),
            "confidence": _dotted(scan, "verdict.confidence"),
            "classes": _dotted(scan, "archive.classes"),
            "entries": _dotted(scan, "archive.entries"),
            "newest_major": _dotted(scan, "class_version.newest_major"),
        }
    if "unpack" in stage_records:
        unpack = payloads.get("unpack") or {}
        facts["unpack"] = {
            "ok": stage_records["unpack"].get("exit_code") == 0 and unpack.get("stage") == "unpack",
            "version": unpack.get("unpack_version"),
            "classes": _dotted(unpack, "archive.classes"),
            "entries": _dotted(unpack, "archive.entries"),
            "encrypted_class_entries": _dotted(unpack, "archive.encrypted_class_entry_count"),
            "embedded_archives": _dotted(unpack, "archive.embedded_archive_count"),
            "parse_errors": len(_dotted(unpack, "loaders.parse_errors", []) or []),
            "custom_classloaders": len(_dotted(unpack, "loaders.custom_classloaders", []) or []),
        }
    if "decompile" in stage_records:
        decompile = payloads.get("decompile") or {}
        facts["decompile"] = {
            "ok": stage_records["decompile"].get("exit_code") == 0 and not decompile.get("limited"),
            "limited": bool(decompile.get("limited")),
            "jar_classes": decompile.get("jar_classes"),
            "unresolved_classes": decompile.get("unresolved_classes"),
            "merged_files": _dotted(decompile, "merged.files"),
            "chosen": decompile.get("chosen"),
            "failure_reasons": decompile.get("failure_reasons"),
        }
    if "normalize" in stage_records:
        normalize = payloads.get("normalize") or {}
        facts["normalize"] = {
            "ok": stage_records["normalize"].get("exit_code") == 0
            and normalize.get("stage") == "normalize",
            "files": normalize.get("files"),
            "renamed_files": normalize.get("renamed_files"),
            "tokens_rewritten": normalize.get("tokens_rewritten"),
            "engine": normalize.get("engine"),
        }
    if "verify" in stage_records:
        verify = payloads.get("verify") or {}
        facts["verify"] = {
            "ok": stage_records["verify"].get("exit_code") == 0
            and bool(_dotted(verify, "summary.ok")),
            "stage_exit_ok": stage_records["verify"].get("exit_code") == 0,
            "compilable_files": _dotted(verify, "summary.compilable_files"),
            "clean_files": _dotted(verify, "summary.clean_files"),
            "source_error_files": _dotted(verify, "summary.source_error_files"),
            "errors": verify.get("errors"),
        }
    return facts


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


StageRunner = Callable[[str, Path], dict[str, Any]]


def run_manifest(
    manifest_path: Path,
    out_path: Optional[Path] = None,
    *,
    base_dir: Optional[Path] = None,
    stage_runner: Optional[StageRunner] = None,
) -> dict[str, Any]:
    """Run every fixture in a manifest and write the JSON report."""
    manifest_path = Path(manifest_path)
    try:
        doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ManifestError(f"cannot read manifest {manifest_path}: {exc}") from exc
    fixtures = validate_manifest(doc)
    root = Path(base_dir) if base_dir is not None else ROOT
    runner = stage_runner or run_stage

    results: list[dict[str, Any]] = []
    passed = failed = missing = 0
    for fixture in fixtures:
        raw_path = Path(fixture["path"])
        jar_path = raw_path if raw_path.is_absolute() else (root / raw_path)
        record: dict[str, Any] = {
            "id": fixture["id"],
            "path": fixture["path"],
            "resolved_path": str(jar_path),
            "status": "ok",
            "sha256": None,
            "expected_sha256": fixture["sha256"],
            "sha256_match": None,
            "size": None,
            "stages": {},
            "facts": {},
            "checks": [],
            "passed": False,
        }
        if not jar_path.is_file():
            record["status"] = "missing"
            missing += 1
            results.append(record)
            continue

        actual_sha = _sha256(jar_path)
        record["sha256"] = actual_sha
        record["size"] = jar_path.stat().st_size
        sha_ok = True
        if fixture["sha256"] is not None:
            sha_ok = actual_sha == fixture["sha256"].lower()
            record["sha256_match"] = sha_ok

        stages = required_stages(fixture["expect"])
        payloads: dict[str, Any] = {}
        stage_records: dict[str, dict[str, Any]] = {}
        for stage in stages:
            result = runner(stage, jar_path)
            payload = result.get("payload")
            meta = {
                "exit_code": result.get("exit_code"),
                "seconds": result.get("seconds"),
            }
            if result.get("error"):
                meta["error"] = result["error"]
            if result.get("stderr_tail"):
                meta["stderr_tail"] = result["stderr_tail"]
            stage_records[stage] = meta
            if isinstance(payload, dict):
                payloads[stage] = payload

        checks = [check_expectation(payloads, expectation) for expectation in fixture["expect"]]
        if fixture["sha256"] is not None:
            checks.insert(
                0,
                {
                    "stage": "fixture",
                    "path": "sha256",
                    "operator": "equals",
                    "expected": fixture["sha256"].lower(),
                    "actual": actual_sha,
                    "pass": sha_ok,
                },
            )
        stages_ok = all(
            meta.get("error") is None and meta.get("exit_code") == 0
            for meta in stage_records.values()
        )
        fixture_passed = (
            sha_ok and stages_ok and bool(checks) and all(check["pass"] for check in checks)
        )
        record["stages"] = stage_records
        record["facts"] = extract_facts(payloads, stage_records)
        record["checks"] = checks
        record["passed"] = fixture_passed
        if fixture_passed:
            passed += 1
        else:
            failed += 1
        results.append(record)

    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "manifest": str(manifest_path),
        "manifest_version": 1,
        "fixtures": results,
        "summary": {
            "total": len(results),
            "passed": passed,
            "failed": failed,
            "missing": missing,
        },
    }
    target = Path(out_path) if out_path is not None else DEFAULT_OUT
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    report["report_path"] = str(target)
    return report


def _print_summary(report: dict[str, Any]) -> None:
    summary = report["summary"]
    print(
        f"coverage matrix: {summary['total']} fixtures, "
        f"{summary['passed']} passed, {summary['failed']} failed, "
        f"{summary['missing']} missing"
    )
    for fixture in report["fixtures"]:
        if fixture["status"] == "missing":
            print(f"  MISSING {fixture['id']}: {fixture['path']}")
            continue
        label = "PASS" if fixture["passed"] else "FAIL"
        checks = fixture["checks"]
        good = sum(1 for check in checks if check["pass"])
        print(f"  {label} {fixture['id']}: {good}/{len(checks)} checks")
        for check in checks:
            if check["pass"]:
                continue
            detail = check.get("error") or (
                f"actual={check.get('actual')!r} expected={check.get('expected')!r}"
            )
            print(f"    {check['stage']}:{check['path']} [{check['operator']}] {detail}")
        for stage, meta in fixture["stages"].items():
            if meta.get("error") or meta.get("exit_code") != 0:
                print(f"    stage {stage}: exit={meta.get('exit_code')} error={meta.get('error')}")


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="xtrax-matrix",
        description="Run the xtrax coverage matrix over a fixture manifest.",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help="fixture manifest JSON (default: corpus/matrix/manifest.json)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_OUT,
        help="report output path (default: work/matrix/report.json)",
    )
    args = parser.parse_args(argv)
    try:
        report = run_manifest(args.manifest, args.out)
    except ManifestError as exc:
        print(f"xtrax-matrix: {exc}", file=sys.stderr)
        return 1
    _print_summary(report)
    summary = report["summary"]
    return 0 if summary["failed"] == 0 and summary["missing"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
