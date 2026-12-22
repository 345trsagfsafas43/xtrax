"""CLI contract checks: one JSON document on stdout, global flags, exit codes."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

XTRAX = Path(__file__).resolve().parent.parent
ENTRY = XTRAX / "xtrax.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-X", "utf8", str(ENTRY), *args],
        cwd=str(XTRAX.parent),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )


def test_info_emits_one_json_document() -> None:
    proc = _run("info")
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    assert payload["stage"] == "info"
    assert isinstance(payload["tools"], list) and payload["tools"]
    assert proc.stderr == ""


def test_missing_jar_emits_json_error_and_exit_1() -> None:
    missing = XTRAX.parent / "corpus" / "__missing__.jar"
    proc = _run("scan", str(missing))
    assert proc.returncode == 1
    payload = json.loads(proc.stdout)
    assert payload["stage"] == "scan"
    assert "jar not found" in payload["error"]
    assert "jar not found" in proc.stderr


def test_out_writes_json_and_keeps_stdout_json(tmp_path: Path) -> None:
    out = tmp_path / "info.json"
    proc = _run("--out", str(out), "info")
    assert proc.returncode == 0
    stdout_payload = json.loads(proc.stdout)
    file_payload = json.loads(out.read_text(encoding="utf-8"))
    assert stdout_payload == file_payload


def test_help_lists_all_stage_commands() -> None:
    proc = _run("--help")
    assert proc.returncode == 0
    for command in ("info", "scan", "decompile", "normalize", "verify", "run"):
        assert command in proc.stdout


def test_global_flags_before_subcommand() -> None:
    proc = _run("--verbose", "info")
    assert proc.returncode == 0
    assert json.loads(proc.stdout)["stage"] == "info"
