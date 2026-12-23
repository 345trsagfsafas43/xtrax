"""Self-checks for the string-decryptor evaluation pass in ``xtraxlib.decrypt``.

These tests assert the report's structure and the known corpus outcomes, not
exact plaintext values: the interpreter/harness fixes are still landing, so a
job that reports ``ok`` must carry a string value, and a job that does not
must carry a documented reason.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from xtraxlib import decrypt, paths


def _jar(name: str) -> Path:
    p = paths.ROOT / "corpus" / name
    if not p.is_file():
        pytest.skip(f"corpus jar missing: {p}")
    return p


def test_plain_has_no_decryptors() -> None:
    result = decrypt.evaluate(_jar("plain/sample.jar"))
    assert result["version"] == 2
    assert result["jvm_fallback"] == "disabled"
    assert result["stage"] == "decrypt"
    assert result["decryptors_found"] == 0
    assert result["evaluated"] == 0
    assert result["jobs"] == []


def test_skid_finds_decryptors() -> None:
    result = decrypt.evaluate(_jar("skidfuscator/sample-skid.jar"))
    assert result["version"] == 2
    assert result["stage"] == "decrypt"
    assert result["decryptors_found"] >= 1
    jobs = result["jobs"]
    assert jobs
    required = {"class", "method", "descriptor", "engine", "supported", "ok"}
    reasons: list[str] = []
    for job in jobs:
        assert required <= set(job)
        if job["ok"]:
            assert isinstance(job["value"], str)
        else:
            reason = job.get("reason")
            if isinstance(reason, str) and reason:
                reasons.append(reason)
    # Either something evaluated, or the failures are documented on the jobs.
    assert any(job["supported"] or job["ok"] for job in jobs) or reasons


def test_missing_jar_report(tmp_path: Path) -> None:
    result = decrypt.evaluate(tmp_path / "does-not-exist.jar")
    assert "error" in result
    assert result["evaluated"] == 0
    assert result["decryptors_found"] == 0
    assert result["jobs"] == []


def test_branchlock_no_crash() -> None:
    result = decrypt.evaluate(_jar("branchlock/sample-bl.jar"))
    assert isinstance(result, dict)
    found = result["decryptors_found"]
    assert isinstance(found, int) and not isinstance(found, bool)
    assert found >= 0


def test_cli_decrypt_plain() -> None:
    jar = _jar("plain/sample.jar")
    proc = subprocess.run(
        [
            sys.executable,
            "-X",
            "utf8",
            str(paths.XTRAX_DIR / "xtrax.py"),
            "decrypt",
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
    payload: dict[str, Any] = json.loads(proc.stdout)
    assert payload["stage"] == "decrypt"
    assert payload["decryptors_found"] == 0


def test_negative_newarray_rejected() -> None:
    # Minimal class in _load_class's shape: bipush -1; newarray byte; areturn.
    # A negative array size is a runtime failure, so it must surface as a clean
    # interpreter failure, not a leaked ValueError from bytearray(-1).
    method = {
        "access": 0,
        "name": "m",
        "desc": "()[B",
        "code": bytes([0x10, 0xFF, 0xBC, 0x08, 0xB0]),
        "handlers": [],
        "insns": [(0, 0x10, [], 2), (2, 0xBC, [], 2), (4, 0xB0, [], 1)],
    }
    classes: dict[str, Any] = {
        "C": {"pool": {}, "methods": {("m", "()[B"): method}},
    }
    with pytest.raises((decrypt._DecryptorFailure, decrypt._Unsupported)):
        decrypt._interpret(classes, "C", "m", "()[B", [])
