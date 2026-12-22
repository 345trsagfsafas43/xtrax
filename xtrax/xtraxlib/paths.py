"""Filesystem layout and external tool resolution for the xtrax driver.

Every path is resolved from this file's location so the driver works from any
working directory. Nothing here touches the network or starts a process.
"""

from __future__ import annotations

import os
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

XTRAX_DIR = Path(__file__).resolve().parent.parent
ROOT = XTRAX_DIR.parent
VENDOR_JARS = ROOT / "vendor" / "jars"
TOOLS = ROOT / "tools"
WORK = ROOT / "work"
CACHE_ROOT = WORK / "cache"
RUNS_ROOT = WORK / "runs"
RULES_DIR = XTRAX_DIR / "rules"
JAVA_HELPER_DIR = XTRAX_DIR / "java"

# Bump when a tool binary or its invocation contract changes in a way that
# should invalidate cached stage output.
TOOLSET_VERSION = "2"
DRIVER_VERSION = "0.1.6"


@dataclass(frozen=True)
class Tool:
    key: str
    label: str
    path: Optional[Path]
    kind: str  # "java-jar", "exe", "java-main", "jar-dir"
    main: Optional[str] = None
    extra: tuple[str, ...] = field(default_factory=tuple)

    @property
    def available(self) -> bool:
        if self.path is None:
            return False
        if self.kind == "jar-dir":
            return self.path.is_dir()
        return self.path.is_file()

    def describe(self) -> dict:
        return {
            "key": self.key,
            "label": self.label,
            "path": str(self.path) if self.path else None,
            "kind": self.kind,
            "main": self.main,
            "available": self.available,
        }


def _first_existing(*candidates: Optional[Path]) -> Optional[Path]:
    for c in candidates:
        if c is not None and c.exists():
            return c
    return None


def _which(name: str) -> Optional[Path]:
    found = shutil.which(name)
    return Path(found) if found else None


def _java_home_bin(name: str) -> Optional[Path]:
    home = os.environ.get("JAVA_HOME")
    if not home:
        return None
    exe = Path(home) / "bin" / (name + (".exe" if sys.platform == "win32" else ""))
    return exe if exe.exists() else None


def resolve_tools() -> dict[str, Tool]:
    java = _first_existing(_which("java"), _java_home_bin("java"))
    javac = _first_existing(_which("javac"), _java_home_bin("javac"))

    tools = {
        "java": Tool("java", "Java runtime", java, "exe"),
        "javac": Tool("javac", "Java compiler", javac, "exe"),
        "vineflower": Tool(
            "vineflower",
            "Vineflower 1.12.0",
            _first_existing(VENDOR_JARS / "vineflower-1.12.0.jar"),
            "java-jar",
        ),
        "cfr": Tool(
            "cfr",
            "CFR 0.152",
            _first_existing(VENDOR_JARS / "cfr-0.152.jar"),
            "java-jar",
        ),
        "procyon": Tool(
            "procyon",
            "Procyon 0.6.0",
            _first_existing(VENDOR_JARS / "procyon-decompiler.jar"),
            "java-jar",
        ),
        "jadx": Tool(
            "jadx",
            "jadx 1.5.7",
            _first_existing(VENDOR_JARS / "jadx-1.5.7-all.jar"),
            "java-main",
            main="jadx.cli.JadxCLI",
        ),
        "krak2": Tool(
            "krak2",
            "Krakatau 2",
            _first_existing(
                ROOT
                / "vendor"
                / "src"
                / "Krakatau"
                / "target"
                / "release"
                / "krak2.exe"
            ),
            "exe",
        ),
        "breversed": Tool(
            "breversed",
            "BReversed",
            _first_existing(
                ROOT
                / "vendor"
                / "src"
                / "BReversed"
                / "app"
                / "build"
                / "libs"
                / "app.jar"
            ),
            "java-main",
            main="xyz.breversed.BReversed",
        ),
        "javadeobf": Tool(
            "javadeobf",
            "JavaDeobfuscator",
            _first_existing(VENDOR_JARS / "JavaDeobfuscator-1.0-SNAPSHOT.jar"),
            "java-main",
            main="me.ANONIMUS.deobf.Deobfuscator",
        ),
        "threadtear": Tool(
            "threadtear",
            "Threadtear 3.0.1",
            _first_existing(VENDOR_JARS / "threadtear-gui-3.0.1-all.jar"),
            "java-main",
            main="me.nov.threadtear.Threadtear",
        ),
        "jbse": Tool(
            "jbse",
            "JBSE 0.12.0",
            _first_existing(VENDOR_JARS / "jbse-0.12.0-SNAPSHOT-shaded.jar"),
            "java-jar",
        ),
        "asm": Tool(
            "asm",
            "ASM 9.10.1",
            _first_existing(VENDOR_JARS),
            "jar-dir",
        ),
        "byteman": Tool(
            "byteman",
            "Byteman 4.0.27",
            _first_existing(
                TOOLS / "byteman" / "byteman-download-4.0.27" / "lib" / "byteman.jar",
                VENDOR_JARS / "byteman-4.0.27-bin.zip",
            ),
            "java-jar",
        ),
        "jacoco": Tool(
            "jacoco",
            "JaCoCo 0.8.16",
            _first_existing(
                TOOLS / "jacoco" / "lib" / "jacococli.jar",
                VENDOR_JARS / "jacoco-0.8.16.zip",
            ),
            "java-jar",
        ),
        "z3": Tool(
            "z3",
            "Z3 5.5.0",
            _first_existing(TOOLS / "z3" / "z3-5.5.0-x64-win" / "bin" / "z3.exe"),
            "exe",
        ),
    }
    return tools


def tool_versions(tools: dict[str, Tool]) -> dict[str, str]:
    """Cheap identity for the toolset used by the cache key.

    Only file size and mtime are used; content hashing every jar on every run
    would cost more than the cache saves.
    """
    out: dict[str, str] = {"toolset": TOOLSET_VERSION, "driver": DRIVER_VERSION}
    for key, tool in sorted(tools.items()):
        if not tool.available or tool.path is None:
            out[key] = "missing"
            continue
        try:
            if tool.path.is_file():
                st = tool.path.stat()
                out[key] = f"{st.st_size}:{int(st.st_mtime)}"
            else:
                out[key] = "dir"
        except OSError:
            out[key] = "error"
    # The javac diagnostic helper affects verify output; changing it must
    # invalidate cached engine verification the same way a tool change does.
    helper = JAVA_HELPER_DIR / "DiagCompile.class"
    try:
        st = helper.stat()
        out["compile_helper"] = f"{st.st_size}:{int(st.st_mtime)}"
    except OSError:
        out["compile_helper"] = "missing"
    return out


def jar_work_dir(sha256: str) -> Path:
    return RUNS_ROOT / sha256[:16]


def jar_cache_dir(sha256: str) -> Path:
    return CACHE_ROOT / sha256[:2] / sha256
