"""Stage: javac verification.

Compiles a tree of decompiled sources against the original jar and classifies
every diagnostic. The split that matters is source errors versus dependency
errors: a decompiler that emits valid Java for classes whose external
libraries are absent is not failing, and counting those as failures hides the
real quality signal.
"""

from __future__ import annotations

import os
import re
import time

JAVA_KEYWORDS = frozenset(
    """abstract assert boolean break byte case catch char class const continue
    default do double else enum extends final finally float for goto if implements
    import instanceof int interface long native new package private protected public
    return short static strictfp super switch synchronized this throw throws transient
    try void volatile while true false null _""".split()
)

IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from . import paths
from .util import ensure_dir, relpath, reset_dir, run

DIAGNOSTIC_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+):(?P<col>\d+): (?P<key>compiler\.(?:err|warn|note)\.[\w.$]+)(?::\s?(?P<msg>.*))?$"
)

DEPENDENCY_KEYS = (
    "cant.resolve",
    "doesnt.exist",
    "cant.access",
    "package.not.visible",
    "not.def.access",
    "cant.apply.symbol",
    "bad.class.file",
    "class.file.has.wrong.version",
)

SOURCE_KEYS = (
    "expected",
    "illegal.start",
    "invalid.meth.decl",
    "premature.eof",
    "unclosed",
    "not.stmt",
    "cant.assign",
    "incompatible.types",
    "missing.ret.stmt",
    "unreachable.stmt",
    "var.not.initialized",
    "operator.cant.be.applied",
    "method.does.not.override",
    "cyclic.inheritance",
    "duplicate.class",
    "already.defined",
    "invalid",
    "malformed",
)


@dataclass
class Diagnostic:
    file: str
    line: int
    col: int
    key: str
    message: str

    @property
    def is_dependency(self) -> bool:
        return any(token in self.key for token in DEPENDENCY_KEYS)

    @property
    def is_source(self) -> bool:
        if self.is_dependency:
            return False
        if any(token in self.key for token in SOURCE_KEYS):
            return True
        # Unknown error keys are treated as source errors: silence here would
        # overstate decompiler quality.
        return self.key.startswith("compiler.err.")


def _java_version(home: Path) -> Optional[int]:
    release = home / "release"
    try:
        text = release.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    match = re.search(r'JAVA_VERSION="([\d.]+)"', text)
    if not match:
        return None
    raw = match.group(1)
    parts = raw.split(".")
    try:
        if parts[0] == "1":
            return int(parts[1])
        return int(parts[0])
    except (IndexError, ValueError):
        return None


def discover_jdks() -> list[tuple[int, Path]]:
    roots = [
        Path(r"C:\Program Files\Eclipse Adoptium"),
        Path(r"C:\Program Files\Java"),
        Path(r"C:\Program Files\Zulu"),
        Path(r"C:\Program Files\Microsoft"),
        paths.TOOLS,
    ]
    found: dict[str, tuple[int, Path]] = {}
    for root in roots:
        if not root.is_dir():
            continue
        for entry in root.iterdir():
            if not entry.is_dir():
                continue
            javac = entry / "bin" / ("javac.exe" if os.name == "nt" else "javac")
            if not javac.is_file():
                continue
            version = _java_version(entry)
            if version is None:
                continue
            found[str(entry).lower()] = (version, entry)
    return sorted(found.values(), key=lambda item: (item[0], str(item[1])))


def javac_for(major: Optional[int]) -> Optional[Path]:
    """Pick the smallest installed JDK that can read a class file of `major`."""
    required = 8
    if major:
        required = max(8, major - 44)
    candidates = discover_jdks()
    for version, home in candidates:
        if version >= required:
            exe = home / "bin" / ("javac.exe" if os.name == "nt" else "javac")
            if exe.is_file():
                return exe
    for version, home in reversed(candidates):
        exe = home / "bin" / ("javac.exe" if os.name == "nt" else "javac")
        if exe.is_file():
            return exe
    fallback = paths.resolve_tools().get("javac")
    return fallback.path if fallback and fallback.available else None


def collect_sources(src_dir: Path) -> list[Path]:
    return sorted(p for p in src_dir.rglob("*.java") if p.is_file())


def invalid_name_reason(path: Path, src_dir: Path) -> Optional[str]:
    """Return why a source path cannot be a valid Java compilation unit.

    Obfuscators emit packages and classes such as `911` or `911$0151`. Those
    are legal JVM binary names but illegal Java identifiers, so javac can
    never accept them no matter how good the decompiler is. They are counted
    separately from source errors.
    """
    rel = path.relative_to(src_dir)
    parts = list(rel.parts)
    if parts and parts[0] == "sources":
        parts = parts[1:]
    if not parts:
        return "empty path"
    last = parts[-1]
    if last.endswith(".java"):
        parts[-1] = last[: -len(".java")]
    for part in parts:
        if not IDENT_RE.match(part):
            return f"not a Java identifier: {part}"
        if part in JAVA_KEYWORDS:
            return f"Java keyword: {part}"
    return None


def partition_sources(
    src_dir: Path, files: list[Path]
) -> tuple[list[Path], list[dict[str, str]]]:
    compilable: list[Path] = []
    invalid: list[dict[str, str]] = []
    for path in files:
        reason = invalid_name_reason(path, src_dir)
        if reason is None:
            compilable.append(path)
        else:
            invalid.append(
                {"file": path.relative_to(src_dir).as_posix(), "reason": reason}
            )
    return compilable, invalid


def _argfile_quote(value: str) -> str:
    # javac's argfile parser treats backslash as an escape character on every
    # platform, so Windows paths are written with forward slashes.
    cleaned = value.replace("\\", "/")
    if any(ch.isspace() for ch in cleaned):
        return '"' + cleaned.replace('"', '\\"') + '"'
    return cleaned


def _write_argfile(path: Path, files: list[Path], classpath: list[str]) -> None:
    lines: list[str] = []
    if classpath:
        joined = ";".join(classpath) if os.name == "nt" else ":".join(classpath)
        lines.append("-classpath " + _argfile_quote(joined))
    for item in files:
        lines.append(_argfile_quote(str(item)))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def parse_diagnostics(text: str) -> list[Diagnostic]:
    out: list[Diagnostic] = []
    for line in text.splitlines():
        match = DIAGNOSTIC_RE.match(line.strip())
        if not match:
            continue
        out.append(
            Diagnostic(
                file=match.group("file"),
                line=int(match.group("line")),
                col=int(match.group("col")),
                key=match.group("key"),
                message=(match.group("msg") or "")[:300],
            )
        )
    return out


def parse_helper_output(text: str) -> list[Diagnostic]:
    """Parse the tab-separated output of xtrax/java/DiagCompile."""
    out: list[Diagnostic] = []
    for raw in text.splitlines():
        parts = raw.split("\t")
        if len(parts) < 6:
            continue
        kind, name, line, col, code, message = parts[:6]
        if not code.startswith("compiler."):
            continue
        try:
            line_no = int(line)
            col_no = int(col)
        except ValueError:
            line_no, col_no = 0, 0
        out.append(
            Diagnostic(
                file=name,
                line=line_no,
                col=col_no,
                key=code,
                message=message[:300],
            )
        )
    return out


def _classpath_string(items: list[str]) -> str:
    return ";".join(items) if os.name == "nt" else ":".join(items)


def compile_tree(
    src_dir: Path,
    jar: Path,
    out_dir: Path,
    major: Optional[int] = None,
    javac: Optional[Path] = None,
    extra_classpath: Optional[list[str]] = None,
    timeout: int = 1800,
    fresh: bool = True,
) -> dict[str, Any]:
    started = time.monotonic()
    files = collect_sources(src_dir)
    compilable, invalid_names = partition_sources(src_dir, files)
    result: dict[str, Any] = {
        "stage": "verify",
        "source_dir": str(src_dir),
        "out_dir": str(out_dir),
        "files": len(files),
        "compilable_files": len(compilable),
        "name_invalid_files": [item["file"] for item in invalid_names],
        "name_invalid_samples": invalid_names[:25],
        "ok": False,
        "errors": 0,
        "warnings": 0,
        "source_errors": 0,
        "dependency_errors": 0,
        "error_files": [],
        "source_error_files": [],
        "dependency_error_files": [],
        "by_key": {},
        "samples": [],
        "classes_emitted": 0,
        "seconds": 0.0,
    }
    if not files:
        result["note"] = "no java sources found"
        result["seconds"] = round(time.monotonic() - started, 3)
        return result
    if not compilable:
        result["note"] = "every source path has a name javac cannot accept"
        result["seconds"] = round(time.monotonic() - started, 3)
        return result

    if fresh:
        reset_dir(out_dir)
    else:
        ensure_dir(out_dir)

    compiler = javac
    if compiler is None:
        compiler = javac_for(major)
    if compiler is None or not Path(compiler).is_file():
        result["note"] = "javac not found"
        result["seconds"] = round(time.monotonic() - started, 3)
        return result

    classpath = [str(jar)]
    if extra_classpath:
        classpath.extend(extra_classpath)

    argfile = out_dir.parent / "javac.args"
    _write_argfile(argfile, compilable, classpath)

    helper_dir = paths.JAVA_HELPER_DIR
    helper_class = helper_dir / "DiagCompile.class"
    java_exe = Path(compiler).with_name("java.exe" if os.name == "nt" else "java")
    used_helper = helper_class.is_file() and java_exe.is_file()
    if used_helper:
        # Batch compile through the javax.tools API: the raw javac formatter
        # prints only simple file names, which collide across packages.
        proc = run(
            [
                str(java_exe),
                "-Xmx2g",
                "-cp",
                str(helper_dir),
                "DiagCompile",
                str(argfile),
                str(out_dir),
                _classpath_string(classpath),
            ],
            timeout=timeout,
        )
        diagnostics = parse_helper_output(proc.stdout)
    else:
        proc = run(
            [
                str(compiler),
                "-proc:none",
                "-nowarn",
                "-XDrawDiagnostics",
                "-encoding",
                "UTF-8",
                "-d",
                str(out_dir),
                "@" + str(argfile),
            ],
            timeout=timeout,
        )
        diagnostics = parse_diagnostics(proc.stderr + "\n" + proc.stdout)
    by_key: dict[str, int] = {}
    error_files: set[str] = set()
    source_files: set[str] = set()
    dependency_files: set[str] = set()
    source_counts: dict[str, int] = {}
    dependency_counts: dict[str, int] = {}
    samples: list[dict[str, Any]] = []

    def source_key(name: str) -> str:
        path = Path(name)
        return relpath(path, src_dir) if path.is_absolute() else name.replace("\\", "/")

    for diag in diagnostics:
        by_key[diag.key] = by_key.get(diag.key, 0) + 1
        if diag.key.startswith("compiler.err."):
            error_files.add(diag.file)
            key = source_key(diag.file)
            if diag.is_dependency:
                dependency_files.add(diag.file)
                dependency_counts[key] = dependency_counts.get(key, 0) + 1
            else:
                source_files.add(diag.file)
                source_counts[key] = source_counts.get(key, 0) + 1
            if len(samples) < 25:
                samples.append(
                    {
                        "file": relpath(Path(diag.file), src_dir)
                        if Path(diag.file).is_absolute()
                        else diag.file,
                        "line": diag.line,
                        "key": diag.key,
                        "message": diag.message,
                        "kind": "dependency" if diag.is_dependency else "source",
                    }
                )

    def relset(items: set[str]) -> list[str]:
        out = []
        for item in sorted(items):
            path = Path(item)
            out.append(relpath(path, src_dir) if path.is_absolute() else item)
        return out

    emitted = sum(1 for _ in out_dir.rglob("*.class")) if out_dir.is_dir() else 0

    if proc.rc != 0 and not diagnostics and len(samples) < 25:
        samples.append(
            {
                "file": "",
                "line": 0,
                "key": "javac.no.diagnostics",
                "message": (proc.stderr or proc.stdout or "").strip()[:300],
                "kind": "failure",
            }
        )

    result.update(
        {
            "ok": proc.rc == 0 and not proc.timed_out,
            "rc": proc.rc,
            "timed_out": proc.timed_out,
            "errors": sum(
                count
                for key, count in by_key.items()
                if key.startswith("compiler.err.")
            ),
            "warnings": sum(
                count
                for key, count in by_key.items()
                if key.startswith("compiler.warn.")
            ),
            "source_errors": sum(
                count
                for key, count in by_key.items()
                if key.startswith("compiler.err.")
                and not any(t in key for t in DEPENDENCY_KEYS)
            ),
            "dependency_errors": sum(
                count
                for key, count in by_key.items()
                if key.startswith("compiler.err.")
                and any(t in key for t in DEPENDENCY_KEYS)
            ),
            "error_files": relset(error_files),
            "source_error_files": relset(source_files),
            "dependency_error_files": relset(dependency_files),
            "source_error_counts": dict(sorted(source_counts.items())),
            "dependency_error_counts": dict(sorted(dependency_counts.items())),
            "by_key": dict(sorted(by_key.items(), key=lambda kv: (-kv[1], kv[0]))),
            "samples": samples,
            "classes_emitted": emitted,
            "compiler": str(compiler),
            "helper": used_helper,
            "seconds": round(time.monotonic() - started, 3),
        }
    )
    return result


def summarize(verify: dict[str, Any]) -> dict[str, Any]:
    files = verify.get("files", 0)
    compilable = verify.get("compilable_files", files)
    name_invalid = len(verify.get("name_invalid_files", []))
    ok = bool(verify.get("ok"))
    errors = verify.get("errors", 0)
    bad = len(verify.get("source_error_files", []))
    failed = (not ok) and errors == 0 and compilable > 0 and not verify.get("note")
    if failed:
        clean = 0
        bad = compilable
    else:
        clean = max(0, compilable - bad)
    ratio = round(clean / compilable, 4) if compilable else 0.0
    return {
        "files": files,
        "compilable_files": compilable,
        "name_invalid_files": name_invalid,
        "ok": ok,
        "failed": failed,
        "rc": verify.get("rc"),
        "compiler": verify.get("compiler"),
        "clean_files": clean,
        "source_error_files": bad,
        "source_clean_ratio": ratio,
        "dependency_error_files": len(verify.get("dependency_error_files", [])),
        "classes_emitted": verify.get("classes_emitted", 0),
        "compiler": verify.get("compiler"),
        "helper": bool(verify.get("helper")),
    }
