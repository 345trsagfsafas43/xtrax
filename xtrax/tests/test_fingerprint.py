"""Self-checks for fingerprint structure metrics and marker rules."""

from __future__ import annotations

from pathlib import Path

import pytest

from xtraxlib import classfile, fingerprint, paths


def _cls(
    name: str,
    access: int = 0x21,
    super_name: str = "java/lang/Object",
    methods: tuple[tuple[str, str, int], ...] = (),
    strings: tuple[str, ...] = (),
    source_file: str | None = "X.java",
) -> classfile.ClassInfo:
    return classfile.ClassInfo(
        name=name,
        super_name=super_name,
        interfaces=(),
        access=access,
        major=52,
        minor=0,
        methods=methods,
        strings=strings,
        source_file=source_file,
    )


def test_structure_counts_synthetic_and_cipher() -> None:
    classes = {
        "a/A": _cls(
            "a/A",
            access=0x1001,
            methods=(("<clinit>", "()V", 0x1008), ("m", "()V", 0x1000)),
            strings=("plaintext", "\u0e01\u0e02\u0e03\u0e04\u0e05\u0e06"),
            source_file=None,
        ),
        "a/B": _cls("a/B", access=0x21, methods=(("m", "()V", 0x0),)),
    }
    s = fingerprint._structure(classes)
    assert s["classes"] == 2
    assert s["class_synthetic_ratio"] == 0.5
    assert s["method_synthetic_ratio"] == 0.6667
    assert s["source_file_ratio"] == 0.5
    assert s["clinit_ratio"] == 0.5
    assert s["encrypted_strings"] == 1
    assert s["encrypted_string_ratio"] == 0.5


def test_name_shape() -> None:
    shape = fingerprint._name_shape(["911/a", "pkg/C", "x/D"])
    assert shape["numeric_package"] == 1
    assert shape["single_char"] == 3
    assert shape["single_char_ratio"] == 1.0


def test_rules_include_structural_branchlock() -> None:
    rules = fingerprint.load_rules()
    bl = next(r for r in rules["rules"] if r["id"] == "branchlock")
    assert bl["mode"] == "all"
    kinds = {e["kind"] for e in bl["evidence"]}
    assert "structure_at_least" in kinds and "structure_at_most" in kinds
    assert bl["weight"] >= 80


def test_structure_evidence_mode() -> None:
    bl = next(r for r in fingerprint.load_rules()["rules"] if r["id"] == "branchlock")
    ev = bl["evidence"][0]
    hit = fingerprint._match_evidence(
        ev, "", set(), "", [], "", set(), "", {"class_synthetic_ratio": 1.0}
    )
    assert hit and hit["metric"] == "class_synthetic_ratio"
    miss = fingerprint._match_evidence(
        ev, "", set(), "", [], "", set(), "", {"class_synthetic_ratio": 0.1}
    )
    assert miss is None


def _jar(name: str) -> Path:
    p = paths.ROOT / "corpus" / name
    if not p.is_file():
        pytest.skip(f"corpus jar missing: {p}")
    return p


def test_branchlock_sample_detected() -> None:
    result = fingerprint.scan(_jar("branchlock/sample-bl.jar"))
    assert result["verdict"]["family"] == "branchlock"
    assert result["verdict"]["confidence"] >= 0.8


def test_plain_sample_not_mislabeled_branchlock() -> None:
    result = fingerprint.scan(_jar("plain/sample.jar"))
    assert result["verdict"]["family"] != "branchlock"


def test_skidfuscator_sample_detected() -> None:
    result = fingerprint.scan(_jar("skidfuscator/sample-skid.jar"))
    assert result["verdict"]["family"] == "skidfuscator"
    assert result["verdict"]["confidence"] >= 0.8


def test_plain_sample_not_mislabeled_skidfuscator() -> None:
    result = fingerprint.scan(_jar("plain/sample.jar"))
    assert result["verdict"]["family"] != "skidfuscator"
