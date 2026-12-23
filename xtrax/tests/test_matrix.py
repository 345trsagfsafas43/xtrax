"""Tests for the coverage matrix harness."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any

import pytest

from xtraxlib import matrix

CORPUS_JAR = Path(__file__).resolve().parents[2] / "corpus" / "plain" / "sample.jar"


def single_class_jar(path: Path) -> Path:
    with zipfile.ZipFile(CORPUS_JAR) as source:
        name = next(n for n in source.namelist() if n.endswith(".class"))
        data = source.read(name)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as target:
        target.writestr(name, data)
    return path


def manifest_doc(fixtures: list[dict[str, Any]]) -> dict[str, Any]:
    return {"version": 1, "fixtures": fixtures}


def test_dotted_get_nested_and_missing() -> None:
    obj = {"a": {"b": [10, {"c": 20}]}}
    assert matrix.dotted_get(obj, "a.b.0") == (True, 10)
    assert matrix.dotted_get(obj, "a.b.1.c") == (True, 20)
    assert matrix.dotted_get(obj, "a.x") == (False, None)
    assert matrix.dotted_get(obj, "a.b.9") == (False, None)
    assert matrix.dotted_get(obj, "a.b.notanint") == (False, None)
    assert matrix.dotted_get(obj, "") == (True, obj)


@pytest.mark.parametrize(
    ("doc", "fragment"),
    [
        ([], "JSON object"),
        ({"version": 2, "fixtures": []}, "version"),
        ({"version": 1, "fixtures": []}, "non-empty"),
        (manifest_doc([{"id": "a", "path": "x.jar", "expect": []}]), "expect"),
        (
            manifest_doc(
                [
                    {
                        "id": "a",
                        "path": "x.jar",
                        "expect": [{"stage": "scan", "path": "a", "equals": 1}],
                    },
                    {
                        "id": "a",
                        "path": "x.jar",
                        "expect": [{"stage": "scan", "path": "a", "equals": 1}],
                    },
                ]
            ),
            "duplicate",
        ),
        (
            manifest_doc(
                [
                    {
                        "id": "a",
                        "path": "x.jar",
                        "sha256": "abc",
                        "expect": [{"stage": "scan", "path": "a", "equals": 1}],
                    }
                ]
            ),
            "sha256",
        ),
        (
            manifest_doc(
                [
                    {
                        "id": "a",
                        "path": "x.jar",
                        "expect": [{"stage": "bogus", "path": "a", "equals": 1}],
                    }
                ]
            ),
            "stage",
        ),
        (
            manifest_doc(
                [{"id": "a", "path": "x.jar", "expect": [{"stage": "scan", "path": "a"}]}]
            ),
            "exactly one operator",
        ),
        (
            manifest_doc(
                [
                    {
                        "id": "a",
                        "path": "x.jar",
                        "expect": [{"stage": "scan", "path": "a", "equals": 1, "min": 0}],
                    }
                ]
            ),
            "exactly one operator",
        ),
        (
            manifest_doc(
                [
                    {
                        "id": "a",
                        "path": "x.jar",
                        "expect": [{"stage": "scan", "path": "a", "min": 0, "extra": 1}],
                    }
                ]
            ),
            "unknown keys",
        ),
    ],
)
def test_validate_manifest_rejects_bad_documents(doc: Any, fragment: str) -> None:
    with pytest.raises(matrix.ManifestError, match=fragment):
        matrix.validate_manifest(doc)


def test_validate_manifest_accepts_valid_document() -> None:
    fixtures = matrix.validate_manifest(
        manifest_doc(
            [
                {
                    "id": "one",
                    "path": "a.jar",
                    "sha256": "0" * 64,
                    "expect": [{"stage": "scan", "path": "verdict.family", "equals": "unmarked"}],
                }
            ]
        )
    )
    assert fixtures[0]["id"] == "one"
    assert fixtures[0]["sha256"] == "0" * 64


def test_required_stages_adds_dependencies_in_order() -> None:
    assert matrix.required_stages([{"stage": "scan"}]) == ["scan"]
    assert matrix.required_stages(
        [{"stage": "verify"}, {"stage": "unpack"}, {"stage": "scan"}]
    ) == ["scan", "unpack", "decompile", "verify"]
    assert matrix.required_stages([{"stage": "normalize"}]) == ["decompile", "normalize"]
    assert matrix.required_stages(
        [{"stage": "scan"}, {"stage": "decompile"}, {"stage": "verify"}]
    ) == ["scan", "decompile", "verify"]


@pytest.mark.parametrize(
    ("expectation", "passed"),
    [
        ({"stage": "scan", "path": "a.b", "equals": 5}, True),
        ({"stage": "scan", "path": "a.b", "equals": 6}, False),
        ({"stage": "scan", "path": "flag", "equals": True}, True),
        ({"stage": "scan", "path": "flag", "equals": 1}, False),
        ({"stage": "scan", "path": "a.b", "not_equals": 6}, True),
        ({"stage": "scan", "path": "list", "contains": "x"}, True),
        ({"stage": "scan", "path": "list", "contains": "z"}, False),
        ({"stage": "scan", "path": "text", "contains": "ell"}, True),
        ({"stage": "scan", "path": "a.b", "min": 5}, True),
        ({"stage": "scan", "path": "a.b", "min": 6}, False),
        ({"stage": "scan", "path": "a.b", "max": 5}, True),
        ({"stage": "scan", "path": "a.b", "max": 4}, False),
        ({"stage": "scan", "path": "a.b", "exists": True}, True),
        ({"stage": "scan", "path": "a.missing", "exists": False}, True),
        ({"stage": "scan", "path": "a.missing", "equals": None}, False),
        ({"stage": "scan", "path": "text", "min": 1}, False),
    ],
)
def test_check_expectation_operators(expectation: dict[str, Any], passed: bool) -> None:
    payloads = {"scan": {"a": {"b": 5}, "flag": True, "list": ["x", "y"], "text": "hello"}}
    check = matrix.check_expectation(payloads, expectation)
    assert check["pass"] is passed


def _write_manifest(path: Path, doc: Any) -> Path:
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def test_missing_fixture_is_reported_not_crashed(tmp_path: Path) -> None:
    manifest = _write_manifest(
        tmp_path / "m.json",
        manifest_doc(
            [
                {
                    "id": "gone",
                    "path": str(tmp_path / "nope.jar"),
                    "expect": [{"stage": "scan", "path": "stage", "equals": "fingerprint"}],
                }
            ]
        ),
    )
    report = matrix.run_manifest(manifest, tmp_path / "report.json")
    assert report["summary"] == {"total": 1, "passed": 0, "failed": 0, "missing": 1}
    fixture = report["fixtures"][0]
    assert fixture["status"] == "missing"
    assert fixture["passed"] is False
    written = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert written["summary"]["missing"] == 1
    assert matrix.main(["--manifest", str(manifest), "--out", str(tmp_path / "r2.json")]) == 1


def test_run_manifest_with_stub_runner_reports_facts(tmp_path: Path) -> None:
    jar = tmp_path / "fake.jar"
    jar.write_bytes(b"not a real jar")
    manifest = _write_manifest(
        tmp_path / "m.json",
        manifest_doc(
            [
                {
                    "id": "stub",
                    "path": str(jar),
                    "expect": [
                        {"stage": "scan", "path": "verdict.family", "equals": "mystery"},
                        {"stage": "normalize", "path": "files", "min": 1},
                    ],
                }
            ]
        ),
    )
    calls: list[str] = []

    def runner(stage: str, path: Path) -> dict[str, Any]:
        calls.append(stage)
        assert path == jar
        if stage == "scan":
            return {
                "payload": {
                    "stage": "fingerprint",
                    "verdict": {"family": "mystery", "confidence": 0.5},
                    "archive": {"classes": 3, "entries": 4},
                },
                "exit_code": 0,
                "seconds": 0.01,
                "error": None,
                "stderr_tail": "",
            }
        return {
            "payload": {"stage": stage, "files": 2, "renamed_files": 0},
            "exit_code": 0,
            "seconds": 0.01,
            "error": None,
            "stderr_tail": "",
        }

    report = matrix.run_manifest(manifest, tmp_path / "report.json", stage_runner=runner)
    assert calls == ["scan", "decompile", "normalize"]
    assert report["summary"] == {"total": 1, "passed": 1, "failed": 0, "missing": 0}
    fixture = report["fixtures"][0]
    assert fixture["passed"] is True
    assert fixture["facts"]["scan"]["family"] == "mystery"
    assert fixture["facts"]["scan"]["classes"] == 3
    assert fixture["facts"]["normalize"]["files"] == 2
    assert len(fixture["sha256"]) == 64
    assert fixture["size"] == jar.stat().st_size


def test_failed_check_and_stage_error_fail_fixture(tmp_path: Path) -> None:
    jar = tmp_path / "fake.jar"
    jar.write_bytes(b"x")
    manifest = _write_manifest(
        tmp_path / "m.json",
        manifest_doc(
            [
                {
                    "id": "bad",
                    "path": str(jar),
                    "expect": [{"stage": "scan", "path": "verdict.family", "equals": "expected"}],
                }
            ]
        ),
    )

    def bad_runner(stage: str, path: Path) -> dict[str, Any]:
        return {
            "payload": {"stage": "fingerprint", "verdict": {"family": "actual"}},
            "exit_code": 0,
            "seconds": 0.0,
            "error": None,
            "stderr_tail": "",
        }

    report = matrix.run_manifest(manifest, tmp_path / "report.json", stage_runner=bad_runner)
    assert report["summary"]["failed"] == 1
    assert report["fixtures"][0]["checks"][0]["pass"] is False

    def error_runner(stage: str, path: Path) -> dict[str, Any]:
        return {
            "payload": None,
            "exit_code": 1,
            "seconds": 0.0,
            "error": "invalid JSON from stage",
            "stderr_tail": "traceback",
        }

    report = matrix.run_manifest(manifest, tmp_path / "report.json", stage_runner=error_runner)
    assert report["summary"]["failed"] == 1
    assert report["fixtures"][0]["passed"] is False


def test_real_scan_through_cli_on_tiny_jar(tmp_path: Path) -> None:
    jar = single_class_jar(tmp_path / "one.jar")
    manifest = _write_manifest(
        tmp_path / "m.json",
        manifest_doc(
            [
                {
                    "id": "tiny",
                    "path": str(jar),
                    "expect": [
                        {"stage": "scan", "path": "stage", "equals": "fingerprint"},
                        {"stage": "scan", "path": "archive.classes", "equals": 1},
                        {"stage": "scan", "path": "verdict.family", "exists": True},
                    ],
                }
            ]
        ),
    )
    out = tmp_path / "report.json"
    assert matrix.main(["--manifest", str(manifest), "--out", str(out)]) == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    fixture = report["fixtures"][0]
    assert fixture["passed"] is True
    assert fixture["stages"]["scan"]["exit_code"] == 0
    assert fixture["facts"]["scan"]["classes"] == 1
    assert "decompile" not in fixture["stages"]
