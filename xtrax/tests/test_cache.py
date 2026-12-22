"""Self-checks for the hash-keyed stage cache."""

from __future__ import annotations

from pathlib import Path

import pytest

from xtraxlib import paths
from xtraxlib.cache import StageCache


def test_key_depends_on_params_and_tools() -> None:
    cache = StageCache("cd" * 32)
    base = cache.key("s", {"a": 1}, {"java": "1"})
    assert base == cache.key("s", {"a": 1}, {"java": "1"})
    assert base != cache.key("s", {"a": 2}, {"java": "1"})
    assert base != cache.key("s", {"a": 1}, {"java": "2"})
    assert base != cache.key("t", {"a": 1}, {"java": "1"})


def test_open_is_hit_only_after_matching_commit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(paths, "CACHE_ROOT", tmp_path / "cache")
    cache = StageCache("ef" * 32)
    key = cache.key("stage-x", {}, {})
    slot = cache.open("stage-x", key)
    assert slot.hit is False
    cache.begin(slot)
    assert slot.directory == tmp_path / "cache" / "ef" / ("ef" * 32) / "stage-x"
    cache.commit(slot, {"tag": "v1"})
    again = cache.open("stage-x", key)
    assert again.hit is True
    other = cache.open("stage-x", "different")
    assert other.hit is False
    assert cache.artifact("stage-x") == slot.directory / "result.json"


def test_begin_wipes_previous_contents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(paths, "CACHE_ROOT", tmp_path / "cache")
    cache = StageCache("12" * 32)
    slot = cache.open("stage-y", "k1")
    cache.begin(slot)
    stale = slot.directory / "stale.txt"
    stale.write_text("old", encoding="utf-8")
    cache.begin(slot)
    assert not stale.exists()


def test_disabled_cache_never_hits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(paths, "CACHE_ROOT", tmp_path / "cache")
    cache = StageCache("34" * 32, enabled=False)
    slot = cache.open("stage-z", "k")
    cache.begin(slot)
    cache.commit(slot, {})
    assert not (slot.directory / "meta.json").exists()
    assert cache.open("stage-z", "k").hit is False
