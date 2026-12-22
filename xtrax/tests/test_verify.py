"""Self-checks for javac verification classification."""

from __future__ import annotations

from pathlib import Path

from xtraxlib import verify


def test_invalid_name_reason() -> None:
    bad = {
        "911/Foo.java": "not a Java identifier: 911",
        "pkg/class.java": "Java keyword: class",
        "pkg/911$1.java": "not a Java identifier: 911$1",
    }
    for rel, reason in bad.items():
        src = Path("/src")
        assert verify.invalid_name_reason(src / rel, src) == reason
    assert verify.invalid_name_reason(Path("/src/pkg/Foo.java"), Path("/src")) is None
    assert verify.invalid_name_reason(Path("/src/pkg/Foo$1.java"), Path("/src")) is None


def test_partition_sources(tmp_path: Path) -> None:
    good = tmp_path / "pkg" / "A.java"
    bad = tmp_path / "911" / "B.java"
    good.parent.mkdir(parents=True)
    bad.parent.mkdir(parents=True)
    good.write_text("package pkg; class A {}\n", encoding="utf-8")
    bad.write_text("package 911; class B {}\n", encoding="utf-8")
    compilable, invalid = verify.partition_sources(tmp_path, [good, bad])
    assert compilable == [good]
    assert invalid == [{"file": "911/B.java", "reason": "not a Java identifier: 911"}]


def test_summarize_clean_ratio() -> None:
    summary = verify.summarize(
        {
            "files": 4,
            "compilable_files": 4,
            "clean_files": 3,
            "name_invalid_files": [{"file": "911/X.java", "reason": "x"}],
            "source_error_files": ["pkg/A.java"],
            "ok": False,
            "errors": 1,
            "rc": 1,
        }
    )
    assert summary["name_invalid_files"] == 1
    assert summary["source_error_files"] == 1
    assert summary["clean_files"] == 3
    assert summary["source_clean_ratio"] == 0.75
    assert summary["helper"] is False


def test_summarize_carries_compiler_evidence() -> None:
    summary = verify.summarize(
        {
            "files": 2,
            "compilable_files": 2,
            "source_error_files": [],
            "ok": True,
            "errors": 0,
            "rc": 0,
            "compiler": "C:/jdk/bin/javac.exe",
            "helper": True,
        }
    )
    assert summary["compiler"] == "C:/jdk/bin/javac.exe"
    assert summary["helper"] is True
    assert summary["source_clean_ratio"] == 1.0


def test_argfile_quotes_spaces() -> None:
    assert (
        verify._argfile_quote("C:\\Program Files\\x.jar") == '"C:/Program Files/x.jar"'
    )
    assert verify._argfile_quote("plain/path.jar") == "plain/path.jar"
