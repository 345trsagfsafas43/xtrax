"""Dump-stage checks for ``xtraxlib.dump`` and the ``dump`` CLI command.

While ``xtraxlib.dump`` is still in flight these tests skip (via
``importorskip``) so the suite stays green; once the module lands they run
against the live implementation.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

XTRAX = Path(__file__).resolve().parent.parent
ENTRY = XTRAX / "xtrax.py"
PLAIN_JAR = XTRAX.parent / "corpus" / "plain" / "sample.jar"


def _dump_module() -> Any:
    return pytest.importorskip("xtraxlib.dump")


def _dumped_names(result: dict[str, Any]) -> list[str]:
    names: list[str] = []
    for item in result.get("dumped", []):
        if isinstance(item, dict):
            for key in ("name", "class", "entry", "path", "class_name"):
                value = item.get(key)
                if isinstance(value, str):
                    names.append(value)
                    break
            else:
                names.append(str(item))
        else:
            names.append(str(item))
    return names


def test_dump_plain_corpus_cli_like() -> None:
    dump = _dump_module()
    if not PLAIN_JAR.is_file():
        pytest.skip(f"corpus jar missing: {PLAIN_JAR}")
    result = dump.dump_jar(PLAIN_JAR)
    assert result["stage"] == "dump"
    assert isinstance(result["dumped"], list)
    assert isinstance(result["ok"], bool)
    assert result["dumped_count"] == len(result["dumped"])
    # Either outcome is acceptable for the plain corpus jar: it may have no
    # Main-Class (ok False with an error/note) or dump nothing successfully.
    # Structure is what is asserted here; the synthetic test below is the
    # positive proof.


def test_dump_missing_jar(tmp_path: Path) -> None:
    dump = _dump_module()
    result = dump.dump_jar(tmp_path / "does-not-exist.jar")
    assert result["stage"] == "dump"
    assert result["ok"] is False
    assert isinstance(result.get("error"), str) and result["error"]


def test_cli_dump_missing_jar_json(tmp_path: Path) -> None:
    _dump_module()
    missing = tmp_path / "does-not-exist.jar"
    proc = subprocess.run(
        [sys.executable, "-X", "utf8", str(ENTRY), "dump", str(missing), "--no-cache"],
        cwd=str(XTRAX.parent),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    payload: dict[str, Any] = json.loads(proc.stdout)
    assert payload["stage"] == "dump"
    assert isinstance(payload.get("error"), str) and payload["error"]


def test_dump_synthetic_main(tmp_path: Path) -> None:
    dump = _dump_module()
    javac = shutil.which("javac")
    jar_tool = shutil.which("jar")
    if not javac or not jar_tool:
        pytest.skip("javac/jar tools not on PATH")

    src_dir = tmp_path / "src"
    src_dir.mkdir()
    hello = src_dir / "Hello.java"
    hello.write_text(
        "public class Hello {\n"
        "    public static void main(String[] args) {\n"
        '        System.out.println("hi");\n'
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    classes_dir = tmp_path / "classes"
    classes_dir.mkdir()
    compiled = subprocess.run(
        [javac, "-d", str(classes_dir), str(hello)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    assert compiled.returncode == 0, compiled.stdout + compiled.stderr

    jar_path = tmp_path / "hello.jar"
    archived = subprocess.run(
        [jar_tool, "cf", str(jar_path), "-C", str(classes_dir), "."],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    assert archived.returncode == 0, archived.stdout + archived.stderr

    result = dump.dump_jar(jar_path, main_class="Hello", timeout_s=30)
    diagnostics = {
        key: result.get(key)
        for key in ("error", "note", "returncode", "output_tail", "dumped_count")
    }
    assert result["ok"] is True, diagnostics
    names = _dumped_names(result)
    assert any(
        name in ("Hello", "Hello.class") or name.endswith("/Hello") or name.endswith("/Hello.class")
        for name in names
    ), names
