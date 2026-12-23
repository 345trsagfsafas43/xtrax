"""CLI contract checks: one JSON document on stdout, global flags, exit codes."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

XTRAX = Path(__file__).resolve().parent.parent
ENTRY = XTRAX / "xtrax.py"
PLAIN_JAR = XTRAX.parent / "corpus" / "plain" / "sample.jar"
ORACLE_RULES = XTRAX.parent / "corpus" / "configs" / "patch-plain.json"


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
    assert payload["stage"] == "fingerprint"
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


def test_run_without_rules_reports_scan_unpack_decompile() -> None:
    """run JSON keeps the legacy keys, adds unpack, and omits patch when no --rules is passed."""
    proc = _run("run", str(PLAIN_JAR))
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["stage"] == "run"
    assert payload["stages"] == ["scan", "unpack", "decompile"]
    assert payload["unpack"]["stage"] == "unpack"
    assert "patch" not in payload
    for key in ("jar", "sha256", "fingerprint", "decompile", "artifacts", "seconds"):
        assert key in payload


def test_run_with_rules_applies_patch_and_reports_it() -> None:
    proc = _run("run", str(PLAIN_JAR), "--rules", str(ORACLE_RULES))
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["stage"] == "run"
    assert payload["stages"] == ["scan", "unpack", "patch", "decompile"]
    assert payload["unpack"]["stage"] == "unpack"
    patch = payload["patch"]
    assert patch["stage"] == "patch"
    assert patch["ok"] is True
    assert patch["changed_entries"] == ["sample/License.class"]
    patched = Path(patch["patched_jar"])
    assert patched.is_file()
    assert str(patched).startswith(payload["artifacts"]["work_dir"])
    # Audit XT-02: decompile must consume the patched artifact — its work
    # dir is keyed by the patched jar's sha, not the input's.
    merged_dir = payload["decompile"]["merged"]["dir"]
    patched_sha16 = patch["patched_sha256"][:16]
    assert patched_sha16 in Path(merged_dir).parts or patched_sha16 in merged_dir
    assert payload["decompile"]["unresolved_classes"] == 0


def test_run_help_advertises_rules_flag() -> None:
    proc = _run("run", "--help")
    assert proc.returncode == 0
    assert "--rules" in proc.stdout
