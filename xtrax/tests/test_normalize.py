"""Self-checks for the name normalizer: maps, rewrites, cache, idempotence."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from xtraxlib import normalize, paths
from xtraxlib.cache import StageCache


def test_sanitize_package_and_class() -> None:
    assert normalize.sanitize_package("911") == "pkg_911"
    assert normalize.sanitize_package("ok") == "ok"
    assert normalize.sanitize_package("this") == "pkg_this"
    assert normalize.sanitize_class("911$0151") == "C911$0151"
    assert normalize.sanitize_class("class") == "Cls_class"
    assert normalize.sanitize_class("Entry") == "Entry"


def test_dedupe_reserves_legal_names() -> None:
    # A generic-map entry must never steal a name that is already legal.
    mapping = normalize._dedupe(
        {"911", "pkg_911"}, normalize.sanitize_class, reserved={"pkg_911"}
    )
    assert mapping["911"] == "C911"
    assert mapping["pkg_911"] == "pkg_911"


def test_lexer_ignores_strings_and_comments() -> None:
    src = '// 911 class Bug\nString s = "911"; /* 911 */ int x = 911;'
    tokens = normalize.lex(src)
    words = [t for k, t in tokens if k == "word"]
    assert "911" not in words
    assert any(k == "str" and "911" in t for k, t in tokens)


def test_normalize_tree_rewrites_declarations_and_keeps_strings(tmp_path: Path) -> None:
    src = tmp_path / "raw"
    (src / "911").mkdir(parents=True)
    text = (
        "package 911;\n"
        "public class 911$0151 {\n"
        '    private static final String S = "911$0151";\n'
        "    911$0151() {}\n"
        "}\n"
    )
    (src / "911" / "911$0151.java").write_text(text, encoding="utf-8")

    out = tmp_path / "norm"
    result = normalize.normalize_tree(src, out)
    assert result["files"] == 1
    assert result["renamed_files"] == 1
    target = out / "pkg_911" / "C911$0151.java"
    assert target.is_file()
    rewritten = target.read_text(encoding="utf-8")
    assert "package pkg_911;" in rewritten
    assert "public class C911$0151" in rewritten
    assert 'S = "911$0151"' in rewritten  # string literal untouched
    assert result["maps"]["class_keys"]["911/911$0151"] == "pkg_911/C911$0151"


def test_vf_constructor_rename_is_rewritten(tmp_path: Path) -> None:
    src = tmp_path / "raw"
    (src / "911").mkdir(parents=True)
    text = (
        "package 911;\n"
        "public class 911$0000 {\n"
        "    _11$0000/* $VF was: 911$0000 */() {}\n"
        "}\n"
    )
    (src / "911" / "911$0000.java").write_text(text, encoding="utf-8")
    out = tmp_path / "norm"
    result = normalize.normalize_tree(src, out)
    rewritten = (out / "pkg_911" / "C911$0000.java").read_text(encoding="utf-8")
    assert "C911$0000/* $VF was: 911$0000 */()" in rewritten
    assert result["vf_constructors_fixed"] == 1


def test_normalize_tree_rejects_overlapping_destination(tmp_path: Path) -> None:
    src = tmp_path / "raw"
    src.mkdir()
    (src / "A.java").write_text("class A {}\n", encoding="utf-8")
    with pytest.raises(ValueError):
        normalize.normalize_tree(src, src / "nested")


def test_normalize_is_idempotent(tmp_path: Path) -> None:
    src = tmp_path / "raw"
    (src / "911").mkdir(parents=True)
    (src / "911" / "911$1.java").write_text(
        'package 911;\nclass 911$1 { String x = "911"; }\n', encoding="utf-8"
    )
    first = tmp_path / "first"
    normalize.normalize_tree(src, first)
    second = tmp_path / "second"
    result = normalize.normalize_tree(first, second)
    assert result["renamed_files"] == 0
    assert result["tokens_rewritten"] == 0


def test_normalize_cached_roundtrip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(paths, "CACHE_ROOT", tmp_path / "cache")
    src = tmp_path / "raw"
    src.mkdir()
    (src / "A.java").write_text("class A {}\n", encoding="utf-8")
    cache = StageCache("ab" * 32)
    first = normalize.normalize_cached(cache, "test", src, {"java": "1"})
    assert first["cached"] is False
    slot = cache.base / "normalize-test"
    assert (slot / "map.json").is_file()
    assert (slot / "result.json").is_file()
    assert (slot / "meta.json").is_file()
    second = normalize.normalize_cached(cache, "test", src, {"java": "1"})
    assert second["cached"] is True
    assert second["files"] == first["files"]
