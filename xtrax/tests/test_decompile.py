"""Self-checks for decompile merge helpers: key folding, jadx aliases, maps."""

from __future__ import annotations

from pathlib import Path

from xtraxlib import decompile


def test_fold_inner_key() -> None:
    assert decompile.fold_inner_key("a/b/Foo$1") == "a/b/Foo"
    assert decompile.fold_inner_key("Foo$Bar") == "Foo"
    assert decompile.fold_inner_key("a/b/Foo") == "a/b/Foo"


def test_loaded_from_comment_and_raw_index(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    (raw / "p000911").mkdir(parents=True)
    (raw / "p000911" / "Main.java").write_text(
        "// JADX INFO: loaded from: classes.dex:911/Main.class\nclass Main {}\n",
        encoding="utf-8",
    )
    (raw / "sources" / "ok").mkdir(parents=True)
    (raw / "sources" / "ok" / "Plain.java").write_text(
        "// JADX INFO: loaded from: C:/tmp/x.jar:ok/Plain.class\nclass Plain {}\n",
        encoding="utf-8",
    )
    index = decompile.jar_raw_index(raw, {"911/Main", "ok/Plain"})
    assert index == {"911/Main": "p000911/Main", "ok/Plain": "ok/Plain"}


def test_normalized_index_uses_class_key_map(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    norm = tmp_path / "norm"
    (raw / "911").mkdir(parents=True)
    (raw / "911" / "A.java").write_text("package 911; class A {}\n", encoding="utf-8")
    (norm / "pkg_911").mkdir(parents=True)
    (norm / "pkg_911" / "A.java").write_text(
        "package pkg_911; class A {}\n", encoding="utf-8"
    )
    doc = {"class_keys": {"911/A": "pkg_911/A"}}
    idx = decompile.normalized_index(raw, norm, doc, {"911/A", "911/Missing"})
    assert idx == {"911/A": "pkg_911/A"}


def test_engine_labels_present() -> None:
    assert set(decompile.ENGINES) == {"vineflower", "cfr", "procyon", "jadx"}
    for engine in decompile.ENGINES:
        assert engine in decompile.ENGINE_LABELS
    assert decompile.PIPELINE_VERSION >= 2
