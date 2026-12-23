"""Engine capability table and class-major routing in the decompile cascade."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any

import pytest

from xtraxlib import decompile


class FakeCache:
    jar_sha256 = "f" * 64

    def __init__(self, base: Path) -> None:
        self.base = base


def make_jar(path: Path, keys: list[str]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as zf:
        for key in keys:
            zf.writestr(key + ".class", b"\xca\xfe\xba\xbe" + bytes(16))
    return path


def test_capability_table_covers_every_engine() -> None:
    assert set(decompile.ENGINE_CAPABILITIES) == set(decompile.ENGINES)
    for engine in decompile.ENGINES:
        cap = decompile.engine_capability(engine)
        assert cap is not None
        assert cap["label"] == decompile.ENGINE_LABELS[engine]
        assert isinstance(cap["max_major"], int)
        assert cap["max_major"] >= 52
        assert isinstance(cap["java_release"], int)
        assert cap["java_release"] + 44 == cap["max_major"]
        assert isinstance(cap["evidence"], str) and cap["evidence"]
    assert decompile.engine_capability("unknown-engine") is None


def test_supports_major_boundaries() -> None:
    assert decompile.supports_major("cfr", None) is True
    assert decompile.supports_major("no-such-engine", 99) is True
    cap = decompile.ENGINE_CAPABILITIES["cfr"]["max_major"]
    assert decompile.supports_major("cfr", cap) is True
    assert decompile.supports_major("cfr", cap + 1) is False


def test_route_engines_all_supported() -> None:
    order = list(decompile.ENGINES)
    active, skipped, fallback = decompile.route_engines(order, 52)
    assert active == order
    assert skipped == []
    assert fallback is False


def test_route_engines_skips_engines_below_jar_major() -> None:
    order = list(decompile.ENGINES)
    # Java 19 (major 63): Vineflower/jadx (cap 65) stay, CFR (62) and
    # Procyon (61) are routed out.
    active, skipped, fallback = decompile.route_engines(order, 63)
    assert active == ["vineflower", "jadx"]
    assert [item["engine"] for item in skipped] == ["cfr", "procyon"]
    assert all(item["reason"] == "class_major_above_engine_cap" for item in skipped)
    assert all(item["jar_major"] == 63 for item in skipped)
    assert fallback is False


def test_route_engines_falls_back_when_nothing_can_read_major() -> None:
    order = list(decompile.ENGINES)
    # Java 22 (major 66) is above every declared cap: run all anyway rather
    # than silently produce zero coverage.
    active, skipped, fallback = decompile.route_engines(order, 66)
    assert active == order
    assert skipped == []
    assert fallback is True


def test_route_engines_none_major_runs_everything() -> None:
    order = ["vineflower", "cfr"]
    active, skipped, fallback = decompile.route_engines(order, None)
    assert active == order
    assert skipped == []
    assert fallback is False


def _stub_cascade(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    major: int,
    engines: list[str] | None = None,
) -> tuple[dict[str, Any], list[str]]:
    calls: list[str] = []

    def stub(
        engine: str,
        jar_path: Path,
        engine_major: int | None,
        tools: dict,
        cache: Any,
        tool_ids: dict[str, str],
        use_cache: bool = True,
        jar_keys: set[str] | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        calls.append(engine)
        return {
            "engine": engine,
            "label": decompile.ENGINE_LABELS.get(engine, engine),
            "pipeline": decompile.PIPELINE_VERSION,
            "ran": True,
            "cached": False,
            "rc": 0,
            "timed_out": False,
            "files": 0,
            "source_error_files": [],
            "source_error_counts": {},
            "seconds": 0.0,
        }

    monkeypatch.setattr(decompile, "_run_engine", stub)
    jar = make_jar(tmp_path / "in.jar", ["pkg/A"])
    report = decompile.cascade(
        jar,
        major=major,
        work_dir=tmp_path / "work",
        tools={},
        cache=FakeCache(tmp_path / "cache"),
        tool_ids={},
        engines=engines,
    )
    return report, calls


def test_cascade_skips_engines_below_jar_major(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    report, calls = _stub_cascade(monkeypatch, tmp_path, major=63)
    assert calls == ["vineflower", "jadx"]
    assert report["cascade_order"] == list(decompile.ENGINES)
    assert [item["engine"] for item in report["skipped_engines"]] == ["cfr", "procyon"]
    assert report["capability_fallback"] is False
    by_engine = {item["engine"]: item for item in report["engines"]}
    assert [item["engine"] for item in report["engines"]] == list(decompile.ENGINES)
    for engine in ("cfr", "procyon"):
        assert by_engine[engine]["ran"] is False
        assert by_engine[engine]["skipped"] is True
        assert by_engine[engine]["skip_reason"] == "class_major_above_engine_cap"
        assert by_engine[engine]["files"] == 0
    assert by_engine["vineflower"]["ran"] is True
    assert by_engine["jadx"]["ran"] is True
    assert report["chosen"] == {engine: 0 for engine in decompile.ENGINES}
    # The skipped engines must not be blamed for the unresolved class.
    assert [item["engine"] for item in report["failures"]] == ["vineflower"]
    saved = json.loads((tmp_path / "work" / "decompile.json").read_text(encoding="utf-8"))
    assert saved["skipped_engines"] == report["skipped_engines"]
    assert saved["capability_fallback"] is False


def test_cascade_fallback_runs_all_engines_for_newer_major(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    report, calls = _stub_cascade(monkeypatch, tmp_path, major=66)
    assert calls == list(decompile.ENGINES)
    assert report["skipped_engines"] == []
    assert report["capability_fallback"] is True
    assert all(item["ran"] is True for item in report["engines"])
    assert all("skipped" not in item for item in report["engines"])


def test_cascade_routes_supported_major_normally(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    report, calls = _stub_cascade(monkeypatch, tmp_path, major=52)
    assert calls == list(decompile.ENGINES)
    assert report["skipped_engines"] == []
    assert report["capability_fallback"] is False
