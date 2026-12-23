"""Rust driver parity checks against the Python fingerprint stage.

The native binary is an implementation of the same stage contract, so every
test here compares its JSON output with the Python oracle on the corpus jars.
Skipped when the binary has not been built yet.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from xtraxlib import paths

EXE_NAMES = ("xtrax.exe", "xtrax")


def _exe() -> Path | None:
    for profile in ("release", "debug"):
        for name in EXE_NAMES:
            candidate = paths.XTRAX_DIR / "target" / profile / name
            if candidate.is_file():
                return candidate
    return None


EXE = _exe()
pytestmark = pytest.mark.skipif(EXE is None, reason="Rust binary not built")


def _run(exe: Path, *args: str) -> tuple[int, dict]:
    proc = subprocess.run(
        [str(exe), *args],
        cwd=str(paths.ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    return proc.returncode, json.loads(proc.stdout)


def _rust_scan(jar: Path) -> dict:
    rc, payload = _run(EXE, "scan", str(jar))
    assert rc == 0, payload
    return payload


def _py_scan(jar: Path) -> dict:
    proc = subprocess.run(
        [
            sys.executable,
            "-X",
            "utf8",
            str(paths.XTRAX_DIR / "xtrax.py"),
            "scan",
            str(jar),
            "--no-cache",
        ],
        cwd=str(paths.ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return json.loads(proc.stdout)


def _strip(payload: dict) -> dict:
    drop = {
        "seconds",
        "jar",
        "cached",
        "engine",
        "error_count",
        "errors",
        # Transform inventory is Python-stage-only for now; the Rust driver
        # mirrors the original scan contract and does not decode bytecode.
        "transforms",
    }
    return {k: v for k, v in payload.items() if k not in drop}


def test_info_contract():
    rc, payload = _run(EXE, "info")
    assert rc == 0
    assert payload["stage"] == "info"
    assert payload["native"] is True
    assert "scan" in payload["commands"]


def test_unknown_command_is_json_error():
    proc = subprocess.run(
        [str(EXE), "frobnicate"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    assert proc.returncode == 1
    payload = json.loads(proc.stdout)
    assert payload["stage"] == "cli"
    assert "unknown command" in payload["error"]


@pytest.mark.parametrize(
    "jar",
    [
        paths.ROOT / "corpus" / "plain" / "sample.jar",
        paths.ROOT / "corpus" / "branchlock" / "sample-bl.jar",
        paths.ROOT / "corpus" / "skidfuscator" / "sample-skid.jar",
    ],
    ids=["plain", "branchlock", "skidfuscator"],
)
def test_scan_matches_python_oracle(jar: Path):
    if not jar.is_file():
        pytest.skip(f"missing corpus jar {jar}")
    rust = _rust_scan(jar)
    py = _py_scan(jar)
    assert rust["sha256"] == hashlib.sha256(jar.read_bytes()).hexdigest()
    assert rust["sha256"] == py["sha256"]
    assert rust["engine"] == "rust"
    assert _strip(rust) == _strip(py)


def test_corpus_families():
    expected = {
        ("plain", "sample.jar"): ("unmarked", 0.2),
        ("branchlock", "sample-bl.jar"): ("branchlock", 0.88),
        ("skidfuscator", "sample-skid.jar"): ("skidfuscator", 0.86),
    }
    for (family_dir, jar_name), (family, confidence) in expected.items():
        jar = paths.ROOT / "corpus" / family_dir / jar_name
        if not jar.is_file():
            pytest.skip(f"missing corpus jar {jar}")
        verdict = _rust_scan(jar)["verdict"]
        assert verdict["family"] == family
        assert verdict["confidence"] == confidence


def test_novaclient_parity_if_present():
    jar = paths.ROOT.parent / "NovaClient-CrackedByDexter.jar"
    if not jar.is_file():
        pytest.skip("NovaClient jar not in Downloads")
    rust = _rust_scan(jar)
    py = _py_scan(jar)
    assert _strip(rust) == _strip(py)
    assert rust["verdict"]["family"] == "zkm"
    assert rust["verdict"]["confidence"] == 0.95
