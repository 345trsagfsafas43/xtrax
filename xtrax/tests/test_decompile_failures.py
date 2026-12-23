"""Failure classification for unresolved decompile classes (engine stubs only)."""

from __future__ import annotations

import zipfile
from pathlib import Path
from typing import Any

import pytest

from xtraxlib import decompile


@pytest.fixture(autouse=True)
def _quiet_progress(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(decompile.progress, "event", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        decompile.verify,
        "compile_tree",
        lambda *args, **kwargs: {"files": 0, "ok": True},
    )


class FakeCache:
    jar_sha256 = "f" * 64

    def __init__(self, base: Path) -> None:
        self.base = base


def make_jar(path: Path, keys: list[str]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as zf:
        for key in keys:
            zf.writestr(key + ".class", b"\xca\xfe\xba\xbe" + bytes(16))
    return path


def place_source(cache_base: Path, engine: str, key: str) -> None:
    rel = key + ".java"
    for stage in ("decompile-" + engine, "normalize-" + engine):
        target = cache_base / stage / "src" / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("class X {}\n", encoding="utf-8")


def engine_result(
    engine: str,
    *,
    rc: int | None = 0,
    timed_out: bool = False,
    files: int = 0,
    output: str = "",
    ran: bool = True,
) -> dict[str, Any]:
    return {
        "engine": engine,
        "label": engine,
        "ran": ran,
        "cached": False,
        "rc": rc,
        "timed_out": timed_out,
        "files": files,
        "output_tail": output,
        "stderr_tail": output[:300],
        "source_error_files": [],
        "source_error_counts": {},
        "seconds": 0.0,
    }


def run_cascade(
    tmp_path: Path, jar: Path, engines: list[str], results: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    def stub(engine: str, *args: object, **kwargs: object) -> dict[str, Any]:
        return results[engine]

    decompile._run_engine = stub  # type: ignore[assignment]
    try:
        return decompile.cascade(
            jar,
            major=52,
            work_dir=tmp_path / "work",
            tools={},
            cache=FakeCache(tmp_path / "cache"),
            tool_ids={},
            engines=engines,
        )
    finally:
        decompile._run_engine = _ORIGINAL_RUN_ENGINE  # type: ignore[assignment]


_ORIGINAL_RUN_ENGINE = decompile._run_engine


def test_classify_failure_reason_codes() -> None:
    assert decompile.classify_failure("cfr", emitted=True) is None
    assert (
        decompile.classify_failure(
            "cfr",
            output_text=(
                "java.lang.IllegalArgumentException: Unsupported class file major version 69"
            ),
        )
        == "unsupported_class_version"
    )
    assert (
        decompile.classify_failure(
            "cfr",
            output_text="Exception in thread main java.lang.OutOfMemoryError: Java heap space",
        )
        == "out_of_memory"
    )
    assert (
        decompile.classify_failure(
            "cfr", output_text="java.lang.VerifyError: Bad type on operand stack"
        )
        == "verify_error"
    )
    assert decompile.classify_failure("cfr", timed_out=True) == "timeout"
    assert decompile.classify_failure("cfr", output_text="[timeout after 900s]") == "timeout"
    assert decompile.classify_failure("cfr", exit_code=1, output_text="boom") == "engine_crash"
    assert decompile.classify_failure("cfr", exit_code=0, output_text="") == "not_emitted"


def test_rescued_classes_are_not_failures(tmp_path: Path) -> None:
    jar = make_jar(tmp_path / "two.jar", ["pkg/A", "pkg/B"])
    cache_base = tmp_path / "cache"
    place_source(cache_base, "vineflower", "pkg/A")
    place_source(cache_base, "cfr", "pkg/B")
    report = run_cascade(
        tmp_path,
        jar,
        ["vineflower", "cfr"],
        {
            "vineflower": engine_result("vineflower", files=1),
            "cfr": engine_result("cfr", files=1),
        },
    )
    assert report["unresolved_classes"] == 0
    assert report["failure_reasons"] == {}
    assert report["failures"] == []
    assert report["failures_truncated"] == 0


@pytest.mark.parametrize(
    ("result_kwargs", "expected"),
    [
        ({"output": "Unsupported class file major version 69"}, "unsupported_class_version"),
        ({"output": "java.lang.OutOfMemoryError: Java heap space"}, "out_of_memory"),
        ({"output": "java.lang.VerifyError: bad"}, "verify_error"),
        ({"timed_out": True, "output": "[timeout after 900s]"}, "timeout"),
        ({"rc": 1, "output": "boom"}, "engine_crash"),
    ],
)
def test_unresolved_class_reason(
    tmp_path: Path, result_kwargs: dict[str, Any], expected: str
) -> None:
    jar = make_jar(tmp_path / "one.jar", ["pkg/Missing"])
    report = run_cascade(
        tmp_path,
        jar,
        ["vineflower"],
        {"vineflower": engine_result("vineflower", files=1, **result_kwargs)},
    )
    assert report["unresolved_classes"] == 1
    assert report["failure_reasons"] == {expected: 1}
    assert len(report["failures"]) == 1
    failure = report["failures"][0]
    assert failure["class"] == "pkg/Missing"
    assert failure["engine"] == "vineflower"
    assert failure["reason"] == expected
    assert isinstance(failure["detail"], str)


def test_not_emitted_when_engine_ran_clean(tmp_path: Path) -> None:
    jar = make_jar(tmp_path / "one.jar", ["pkg/Missing"])
    report = run_cascade(
        tmp_path,
        jar,
        ["vineflower"],
        {"vineflower": engine_result("vineflower", files=1)},
    )
    assert report["failure_reasons"] == {"not_emitted": 1}


def test_no_classes_when_engine_ran_clean_with_zero_files(tmp_path: Path) -> None:
    jar = make_jar(tmp_path / "one.jar", ["pkg/Missing"])
    # A silent engine that emitted nothing at all is distinguished from one
    # that produced sources but skipped this class.
    report = run_cascade(
        tmp_path,
        jar,
        ["vineflower"],
        {"vineflower": engine_result("vineflower", files=0)},
    )
    assert report["failure_reasons"] == {"no_classes": 1}


def test_most_informative_engine_wins(tmp_path: Path) -> None:
    jar = make_jar(tmp_path / "one.jar", ["pkg/Missing"])
    report = run_cascade(
        tmp_path,
        jar,
        ["vineflower", "cfr"],
        {
            "vineflower": engine_result("vineflower", files=1),
            "cfr": engine_result("cfr", rc=1, output="Unsupported class file major version 69"),
        },
    )
    assert report["failures"][0]["engine"] == "cfr"
    assert report["failure_reasons"] == {"unsupported_class_version": 1}


def test_failures_list_is_capped_and_counts_are_complete(tmp_path: Path) -> None:
    jar = make_jar(tmp_path / "many.jar", [f"pkg/C{i:03d}" for i in range(205)])
    report = run_cascade(
        tmp_path,
        jar,
        ["vineflower"],
        {"vineflower": engine_result("vineflower", rc=1, output="crash", files=1)},
    )
    assert report["unresolved_classes"] == 205
    assert report["failure_reasons"] == {decompile.FAILURE_REASONS[4]: 205}
    assert len(report["failures"]) == decompile.MAX_FAILURE_ENTRIES == 200
    assert report["failures_truncated"] == 5


def test_limited_report_has_empty_failures(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    jar = make_jar(tmp_path / "limited.jar", ["pkg/A", "pkg/B"])
    monkeypatch.setenv("XTRAX_MAX_CLASSES", "1")
    report = decompile.cascade(
        jar,
        major=52,
        work_dir=tmp_path / "work",
        tools={},
        cache=FakeCache(tmp_path / "cache"),
        tool_ids={},
        engines=["vineflower"],
    )
    assert report["limited"] is True
    assert report["failure_reasons"] == {}
    assert report["failures"] == []
    assert report["failures_truncated"] == 0
