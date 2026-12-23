"""Rewrite-stage checks for proven-constant decryptor call replacement."""

from __future__ import annotations

import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from xtraxlib import decrypt, paths, rewrite, transforms

XTRAX = Path(__file__).resolve().parent.parent
ENTRY = XTRAX / "xtrax.py"


def _jar(rel: str) -> Path:
    p = paths.ROOT / "corpus" / rel
    if not p.is_file():
        pytest.skip(f"corpus jar missing: {p}")
    return p


def _entry_bytes(jar: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(jar) as zf:
        return {n: zf.read(n) for n in zf.namelist()}


def test_empty_map_roundtrip_preserves_entries(tmp_path: Path) -> None:
    plain = _jar("plain/sample.jar")
    out = tmp_path / "plain-copy.jar"
    report = rewrite.rewrite_jar(plain, {}, out)
    assert report["stage"] == "rewrite"
    assert report["replaced"] == 0
    assert report["classes_touched"] == 0
    before = _entry_bytes(plain)
    after = _entry_bytes(out)
    assert list(after) == list(before)
    for name, data in before.items():
        assert after[name] == data, name


def test_rewrite_skid_replaces_proven_sites(tmp_path: Path) -> None:
    skid = _jar("skidfuscator/sample-skid.jar")
    report = decrypt.evaluate(skid)
    values = rewrite.values_from_report(skid, report)
    assert values, "expected recoverable decryptor values on skid corpus"
    out = tmp_path / "skid-rewritten.jar"
    result = rewrite.rewrite_jar(skid, values, out)
    assert result["replaced"] >= 1
    assert result["classes_touched"] >= 1
    # Every rewritten class still parses.
    for name, data in _entry_bytes(out).items():
        if name.endswith(".class"):
            transforms._parse_class(data)
    # At least one recovered plaintext now lives in a class constant pool.
    blobs = b"".join(_entry_bytes(out).values())
    assert b"SHA-256" in blobs


def test_cli_rewrite_plain(tmp_path: Path) -> None:
    plain = _jar("plain/sample.jar")
    proc = subprocess.run(
        [
            sys.executable,
            "-X",
            "utf8",
            str(ENTRY),
            "rewrite",
            str(plain),
            "--no-cache",
            "--out-jar",
            str(tmp_path / "rewritten.jar"),
        ],
        cwd=str(paths.ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    payload: dict = json.loads(proc.stdout)
    assert payload["stage"] == "rewrite"
    assert payload["replaced"] == 0
    assert payload["cached"] is False


def test_cli_rewrite_missing_jar_is_json_error(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist.jar"
    proc = subprocess.run(
        [sys.executable, "-X", "utf8", str(ENTRY), "rewrite", str(missing), "--no-cache"],
        cwd=str(paths.ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    payload: dict = json.loads(proc.stdout)
    assert payload["stage"] == "rewrite"
    assert isinstance(payload.get("error"), str) and payload["error"]
