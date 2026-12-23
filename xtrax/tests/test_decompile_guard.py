"""Pre-flight size guard for the decompile cascade.

Engine processes are stubbed, so nothing here launches java or writes into
the repo work directory.
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from xtraxlib import decompile
from xtraxlib.cache import StageCache

ENV_NAMES = (
    "XTRAX_MAX_CLASSES",
    "XTRAX_MAX_JAR_BYTES",
    "XTRAX_MAX_UNCOMPRESSED_BYTES",
    "XTRAX_MAX_ENTRIES",
)


@pytest.fixture(autouse=True)
def _clear_env_and_progress(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    # The cascade emits progress lines; keep the repo's work/activity.jsonl out of it.
    monkeypatch.setattr(decompile.progress, "event", lambda *args, **kwargs: None)


def make_jar(path: Path, classes: int = 3, resources: int = 0, pad: int = 0) -> Path:
    """Zip with fake class entries (ZIP_STORED keeps sizes deterministic)."""
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as zf:
        for index in range(classes):
            zf.writestr(f"pkg/C{index}.class", b"\xca\xfe\xba\xbe" + bytes(16))
        for index in range(resources):
            zf.writestr(f"res/r{index}.txt", b"x")
        if pad:
            zf.writestr("big.bin", b"0" * pad)
    return path


def uncompressed_total(jar: Path) -> int:
    with zipfile.ZipFile(jar) as zf:
        return sum(info.file_size for info in zf.infolist())


def cache_for() -> StageCache:
    # enabled=False: no cache slot is opened or written anywhere.
    return StageCache("f" * 64, enabled=False)


def test_limits_from_env_defaults() -> None:
    assert decompile.limits_from_env() == {
        "max_classes": 5000,
        "max_jar_bytes": 200 * 1024 * 1024,
        "max_uncompressed_bytes": 1024 * 1024 * 1024,
        "max_entries": 200_000,
    }


def test_limits_from_env_reads_valid_values(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XTRAX_MAX_CLASSES", " 7 ")
    monkeypatch.setenv("XTRAX_MAX_JAR_BYTES", "1000")
    monkeypatch.setenv("XTRAX_MAX_UNCOMPRESSED_BYTES", "2000")
    monkeypatch.setenv("XTRAX_MAX_ENTRIES", "9")
    assert decompile.limits_from_env() == {
        "max_classes": 7,
        "max_jar_bytes": 1000,
        "max_uncompressed_bytes": 2000,
        "max_entries": 9,
    }


def test_limits_from_env_bad_values_fall_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("XTRAX_MAX_CLASSES", "lots")
    monkeypatch.setenv("XTRAX_MAX_JAR_BYTES", "")
    monkeypatch.setenv("XTRAX_MAX_UNCOMPRESSED_BYTES", "0")
    monkeypatch.setenv("XTRAX_MAX_ENTRIES", "-5")
    assert decompile.limits_from_env() == {
        "max_classes": decompile.DEFAULT_MAX_CLASSES,
        "max_jar_bytes": decompile.DEFAULT_MAX_JAR_BYTES,
        "max_uncompressed_bytes": decompile.DEFAULT_MAX_UNCOMPRESSED_BYTES,
        "max_entries": decompile.DEFAULT_MAX_ENTRIES,
    }


def test_coarse_boundary_counts_and_sizes(tmp_path: Path) -> None:
    jar = make_jar(tmp_path / "small.jar", classes=4, resources=1)
    checked = decompile.check_limits(jar)
    assert checked["limited"] is False
    assert checked["note"] is None
    assert checked["tripped"] == []
    assert checked["class_count"] == 4
    assert checked["entry_count"] == 5
    assert checked["jar_bytes"] == jar.stat().st_size
    assert checked["uncompressed_bytes"] == uncompressed_total(jar)
    assert checked["limits"] == decompile.limits_from_env()

    empty = make_jar(tmp_path / "empty.jar", classes=0)
    checked_empty = decompile.check_limits(empty)
    assert checked_empty["limited"] is False
    assert checked_empty["class_count"] == 0
    assert checked_empty["entry_count"] == 0


def test_class_count_boundary(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    jar = make_jar(tmp_path / "classes.jar", classes=4)

    monkeypatch.setenv("XTRAX_MAX_CLASSES", "4")
    assert decompile.check_limits(jar)["limited"] is False

    monkeypatch.setenv("XTRAX_MAX_CLASSES", "3")
    checked = decompile.check_limits(jar)
    assert checked["limited"] is True
    assert [item["limit"] for item in checked["tripped"]] == ["max_classes"]
    assert checked["tripped"][0]["value"] == 4
    assert checked["tripped"][0]["threshold"] == 3
    assert "classes 4 > 3" in checked["note"]
    assert "XTRAX_MAX_CLASSES" in checked["note"]


def test_jar_bytes_boundary(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    jar = make_jar(tmp_path / "bytes.jar", classes=2)
    size = jar.stat().st_size

    monkeypatch.setenv("XTRAX_MAX_JAR_BYTES", str(size))
    assert decompile.check_limits(jar)["limited"] is False

    monkeypatch.setenv("XTRAX_MAX_JAR_BYTES", str(size - 1))
    checked = decompile.check_limits(jar)
    assert checked["limited"] is True
    assert [item["limit"] for item in checked["tripped"]] == ["max_jar_bytes"]
    assert checked["tripped"][0]["value"] == size
    assert checked["tripped"][0]["threshold"] == size - 1
    assert "jar bytes" in checked["note"]
    assert "XTRAX_MAX_JAR_BYTES" in checked["note"]


def test_uncompressed_bytes_boundary(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    jar = make_jar(tmp_path / "uncompressed.jar", classes=3, pad=4096)
    total = uncompressed_total(jar)

    monkeypatch.setenv("XTRAX_MAX_UNCOMPRESSED_BYTES", str(total))
    assert decompile.check_limits(jar)["limited"] is False

    monkeypatch.setenv("XTRAX_MAX_UNCOMPRESSED_BYTES", str(total - 1))
    checked = decompile.check_limits(jar)
    assert checked["limited"] is True
    assert [item["limit"] for item in checked["tripped"]] == ["max_uncompressed_bytes"]
    assert checked["tripped"][0]["value"] == total
    assert "XTRAX_MAX_UNCOMPRESSED_BYTES" in checked["note"]


def test_entry_count_boundary(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    jar = make_jar(tmp_path / "entries.jar", classes=2, resources=1)
    entries = 3

    monkeypatch.setenv("XTRAX_MAX_ENTRIES", str(entries))
    assert decompile.check_limits(jar)["limited"] is False

    monkeypatch.setenv("XTRAX_MAX_ENTRIES", str(entries - 1))
    checked = decompile.check_limits(jar)
    assert checked["limited"] is True
    assert [item["limit"] for item in checked["tripped"]] == ["max_entries"]
    assert checked["tripped"][0]["value"] == entries
    assert "entries 3 > 2" in checked["note"]
    assert "XTRAX_MAX_ENTRIES" in checked["note"]


def test_multiple_limits_reported_together(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    jar = make_jar(tmp_path / "multi.jar", classes=6)
    monkeypatch.setenv("XTRAX_MAX_CLASSES", "2")
    monkeypatch.setenv("XTRAX_MAX_JAR_BYTES", "1")
    checked = decompile.check_limits(jar)
    assert checked["limited"] is True
    limits = {item["limit"] for item in checked["tripped"]}
    assert limits == {"max_classes", "max_jar_bytes"}
    assert "XTRAX_MAX_CLASSES" in checked["note"]
    assert "XTRAX_MAX_JAR_BYTES" in checked["note"]


def test_explicit_limits_argument_overrides_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    jar = make_jar(tmp_path / "override.jar", classes=2)
    monkeypatch.setenv("XTRAX_MAX_CLASSES", "100")
    # Partial dict: unset keys fall back to defaults, not to the environment.
    checked = decompile.check_limits(jar, {"max_classes": 1})
    assert checked["limited"] is True
    assert [item["limit"] for item in checked["tripped"]] == ["max_classes"]
    assert checked["limits"]["max_classes"] == 1
    assert checked["limits"]["max_entries"] == decompile.DEFAULT_MAX_ENTRIES


def test_cascade_guard_blocks_without_launching_engine(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    jar = make_jar(tmp_path / "big.jar", classes=6)
    monkeypatch.setenv("XTRAX_MAX_CLASSES", "5")

    def boom(*args: object, **kwargs: object) -> dict:
        raise AssertionError("engine runner must not be called when limited")

    monkeypatch.setattr(decompile, "_run_engine", boom)
    monkeypatch.setattr(decompile, "engine_command", boom)

    work = tmp_path / "work"
    work.mkdir()
    report = decompile.cascade(
        jar,
        major=52,
        work_dir=work,
        tools={},
        cache=cache_for(),
        tool_ids={},
    )

    assert report["stage"] == "decompile"
    assert report["limited"] is True
    assert report["ok"] is False
    assert report["engines"] == []
    assert report["cascade_order"] == list(decompile.ENGINES)
    assert report["chosen"] == {engine: 0 for engine in decompile.ENGINES}
    assert report["merged"] == {
        "dir": None,
        "files": 0,
        "verify": {},
        "samples": [],
    }
    assert report["jar"] == str(jar)
    assert report["sha256"] == "f" * 64
    assert report["pipeline"] == decompile.PIPELINE_VERSION
    assert report["map_version"] == decompile.normalize.MAP_VERSION
    assert report["jar_classes"] == 6
    assert report["class_count"] == 6
    assert report["entry_count"] == 6
    assert report["jar_bytes"] == jar.stat().st_size
    assert report["uncompressed_bytes"] == uncompressed_total(jar)
    assert report["limits"]["max_classes"] == 5
    assert [item["limit"] for item in report["tripped"]] == ["max_classes"]
    assert "classes 6 > 5" in report["note"]
    assert "XTRAX_MAX_CLASSES" in report["note"]
    assert isinstance(report["seconds"], float)

    # No partial output tree, and the stage artifact on disk matches the return.
    assert not (work / "src").exists()
    saved = json.loads((work / "decompile.json").read_text(encoding="utf-8"))
    assert saved["limited"] is True
    assert saved["note"] == report["note"]
    assert json.loads((work / "chosen.json").read_text(encoding="utf-8")) == {}


def test_cascade_under_limits_runs_stub_engine(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    jar = make_jar(tmp_path / "tiny.jar", classes=1)
    calls: list[str] = []

    def stub(
        engine: str,
        jar_path: Path,
        major: int | None,
        tools: dict,
        cache: StageCache,
        tool_ids: dict[str, str],
        use_cache: bool = True,
        jar_keys: set[str] | None = None,
        **kwargs: object,
    ) -> dict:
        calls.append(engine)
        return {
            "engine": engine,
            "label": decompile.ENGINE_LABELS.get(engine, engine),
            "pipeline": decompile.PIPELINE_VERSION,
            "ran": False,
            "cached": False,
            "error": "stub",
            "files": 0,
            "seconds": 0.0,
        }

    monkeypatch.setattr(decompile, "_run_engine", stub)

    work = tmp_path / "work"
    report = decompile.cascade(
        jar,
        major=52,
        work_dir=work,
        tools={},
        cache=cache_for(),
        tool_ids={},
        engines=["vineflower"],
    )

    assert calls == ["vineflower"]
    assert not report.get("limited")
    assert "ok" not in report
    assert [item["engine"] for item in report["engines"]] == ["vineflower"]
    assert report["jar_classes"] == 1
    assert report["unresolved_classes"] == 1
    assert report["chosen"] == {"vineflower": 0}
    assert report["merged"]["files"] == 0
    assert (work / "decompile.json").is_file()


def test_limited_report_keeps_normal_key_set(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    jar = make_jar(tmp_path / "keys.jar", classes=3)

    def stub(*args: object, **kwargs: object) -> dict:
        return {
            "engine": "vineflower",
            "label": "stub",
            "pipeline": decompile.PIPELINE_VERSION,
            "ran": False,
            "cached": False,
            "error": "stub",
            "files": 0,
            "seconds": 0.0,
        }

    monkeypatch.setattr(decompile, "_run_engine", stub)
    normal = decompile.cascade(
        jar,
        major=52,
        work_dir=tmp_path / "work-normal",
        tools={},
        cache=cache_for(),
        tool_ids={},
        engines=["vineflower"],
    )

    monkeypatch.setenv("XTRAX_MAX_CLASSES", "2")
    limited = decompile.cascade(
        jar,
        major=52,
        work_dir=tmp_path / "work-limited",
        tools={},
        cache=cache_for(),
        tool_ids={},
        engines=["vineflower"],
    )

    assert limited["limited"] is True
    extra = set(limited) - set(normal)
    assert extra == {
        "ok",
        "limited",
        "note",
        "limits",
        "tripped",
        "class_count",
        "entry_count",
        "jar_bytes",
        "uncompressed_bytes",
    }
    assert set(normal) <= set(limited)
