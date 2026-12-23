"""Runtime class-dump pass (item 20): run a jar under the xtrax dump agent
and report the bytecode of every class the JVM loaded.

The agent (``xtrax/java/XtraxDumpAgent.java``) is compiled into a throwaway
agent jar, attached with ``-javaagent``, and writes each class's bytes to
``<out_dir>/<slash/name>.class`` without modifying them.

Agent coverage (verified against ``XtraxDumpAgent.java``):

* Covered: classes defined at runtime via the normal ``defineClass`` path
  reach the ``ClassFileTransformer`` and are dumped.
* Covered, best-effort: classes loaded before an ``agentmain`` attach
  never passed through the transformer, so ``install`` calls
  ``retransformClasses`` over every already-loaded class (skipping arrays,
  primitives and the agent itself), retrying class-by-class if the batch
  call fails. Classes the JVM refuses to retransform are silently
  skipped, so this path is not a guarantee of completeness.
* NOT covered: ``Unsafe.defineAnonymousClass`` classes never go through
  a ``ClassFileTransformer``, so they are not dumped. Hidden classes
  (``Lookup.defineHiddenClass``) likewise bypass transformers.

Main-class discovery reads only the outer ``META-INF/MANIFEST.MF`` main
section (folded/wrapped lines unfolded, surrounding quotes stripped). A
``Main-Class`` inside an embedded jar's own manifest (e.g.
``META-INF/jars/*.jar``) is not the outer jar's entry point and is not
used. A modular jar (``module-info.class`` present, no ``Main-Class``)
is NOT launched via ``--module``: deriving the module name and its main
class from the ``module-info.class`` constant pool is not attempted;
pass ``main_class`` explicitly for such jars.

Classpath handling: the launch uses ``-cp <jar>`` rather than ``java
-jar``, so manifest ``Class-Path`` entries would otherwise be lost.
Entries from the outer manifest's ``Class-Path`` header are resolved
relative to the jar's directory, kept only when they exist on disk,
deduplicated (and the jar itself excluded), appended to ``-cp``, and
reported in ``classpath_added``. The jar's own directory and embedded
jars (``META-INF/jars/*.jar``, ``libs/``) are NOT added implicitly —
only explicit ``Class-Path`` entries propagate.

Execution runs through ``xtraxlib.sandbox.run_sandboxed``: throwaway
working directory, allowlist-scrubbed environment, wall-clock timeout,
memory/output caps, kill-tree on limits. Network isolation is NOT
enforced (the sandbox result reports ``network_isolation`` honestly);
only dump jars you trust — a hostile ``main`` still runs with the
caller's user privileges and filesystem access. Never run elevated.

Returns a facts report; target failures (crashes, timeouts, non-zero exits)
are reported, never raised. The report carries the sanitized ``argv``
actually run, the ``cwd`` used, a ``failure`` classification (one of
``None``, ``"no-main"``, ``"java-missing"``, ``"agent-build-failed"``,
``"target-crash"``, ``"timeout"``, ``"jar-missing"``, ``"run-error"``,
``"preflight"``), and ``partial`` (true when classes were dumped but an
error is also present, e.g. a crash or timeout after some classes loaded).

Execution-safety preflight: before anything is launched, a static facts
block is computed from the jar alone (no execution) and carried in the
report as ``preflight`` (jar size, entry/class counts, newest class-file
major, native-library entries, manifest Class-Path count and suspicious
manifest keys, Main-Class resolution and its source, embedded jars, and
the expected sandbox network isolation) plus ``preflight_warnings``.
Warnings never block a run by themselves. The one exception is the
opt-in gate: with ``require_ack=True`` and ``ack=False`` (both default
``False``, so default behaviour is unchanged), a non-empty warnings
list refuses the launch with ``failure="preflight"`` and an error
listing the warnings; pass ``ack=True`` to proceed anyway.
"""

from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import zipfile
from pathlib import Path
from typing import Any, Optional

from . import classfile, paths, sandbox, zip as ziputil

DUMP_VERSION = 1

AGENT_SOURCE_NAME = "XtraxDumpAgent.java"
OUTPUT_TAIL_CHARS = 4000
COMPILE_TIMEOUT_S = 120

PREFLIGHT_LIST_CAP = 20
LARGE_JAR_BYTES = 100 * 1024 * 1024
NATIVE_SUFFIXES = (".dll", ".so", ".dylib", ".jnilib")
# Manifest headers that make a jar do more than run its Main-Class when
# launched (agent attachment or JVM flag injection). ``class-path`` is
# deliberately absent: it is handled separately (see ``_discover_classpath``)
# and only counted in the preflight facts.
SUSPICIOUS_MANIFEST_KEYS = frozenset(
    {
        "premain-class",
        "agent-class",
        "launcher-agent-class",
        "can-retransform-classes",
        "can-retain-original-method-body",
        "add-opens",
        "add-exports",
    }
)


def _tail(text: Any) -> str:
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    return str(text)[-OUTPUT_TAIL_CHARS:]


def _resolve_java(java_exe: Optional[str | Path]) -> Optional[Path]:
    if java_exe:
        candidate = Path(java_exe).expanduser()
        if candidate.is_file():
            return candidate.resolve()
        found = shutil.which(str(java_exe))
        return Path(found).resolve() if found else None
    tool = paths.resolve_tools().get("java")
    return tool.path if tool is not None else None


def _resolve_javac(java: Optional[Path]) -> Optional[Path]:
    tool = paths.resolve_tools().get("javac")
    if tool is not None and tool.path is not None:
        return tool.path
    if java is not None:
        sibling = java.parent / ("javac.exe" if sys.platform == "win32" else "javac")
        if sibling.is_file():
            return sibling
    found = shutil.which("javac")
    return Path(found) if found else None


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1].strip()
    return value


def _read_main_manifest(jar: Path) -> dict[str, str]:
    """Parse the main section of META-INF/MANIFEST.MF into {lower-key: value}.

    Wrapped (folded) lines are unfolded per the manifest spec; parsing
    stops at the first blank line, so per-entry sections cannot leak
    headers into the main section. Surrounding quotes are stripped from
    values. Returns {} when the jar or manifest cannot be read.
    """
    try:
        with zipfile.ZipFile(jar) as zf:
            try:
                raw = zf.read("META-INF/MANIFEST.MF")
            except KeyError:
                return {}
    except (OSError, zipfile.BadZipFile):
        return {}
    unfolded: list[str] = []
    for line in raw.decode("utf-8", errors="replace").replace("\r\n", "\n").split("\n"):
        if not line:
            break
        if line.startswith(" ") and unfolded:
            unfolded[-1] += line[1:]
        else:
            unfolded.append(line)
    headers: dict[str, str] = {}
    for line in unfolded:
        key, sep, value = line.partition(":")
        if not sep:
            continue
        headers[key.strip().lower()] = _strip_quotes(value)
    return headers


def _discover_main_class(jar: Path) -> Optional[str]:
    """Read Main-Class from META-INF/MANIFEST.MF, honouring folded lines."""
    value = _read_main_manifest(jar).get("main-class", "")
    return value or None


def _has_module_info(jar: Path) -> bool:
    try:
        with zipfile.ZipFile(jar) as zf:
            return "module-info.class" in zf.namelist()
    except (OSError, zipfile.BadZipFile):
        return False


_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:(?://|)")


def _discover_classpath(jar: Path) -> list[Path]:
    """Resolve manifest Class-Path entries that exist on disk.

    Entries are resolved relative to the jar's directory (absolute
    entries are kept as-is), URL-escaped characters are decoded, remote
    URLs are skipped, and results are deduplicated in manifest order.
    """
    raw = _read_main_manifest(jar).get("class-path", "")
    if not raw:
        return []
    jar_dir = jar.parent
    resolved: list[Path] = []
    seen: set[str] = set()
    for token in raw.split():
        entry = _strip_quotes(token)
        if not entry:
            continue
        # Remote / nested URLs (http://..., jar:...) are not local files.
        # A Windows drive path (C:\\...) also matches the scheme shape,
        # so only treat it as a URL when it is not a drive-letter path.
        is_drive = len(entry) >= 2 and entry[1] == ":" and entry[0].isalpha()
        if not is_drive and _URL_SCHEME_RE.match(entry):
            continue
        entry = urllib.parse.unquote(entry)
        candidate = Path(entry)
        if not candidate.is_absolute():
            candidate = jar_dir / candidate
        try:
            candidate = candidate.resolve()
        except OSError:
            continue
        if str(candidate) == str(jar):
            continue
        key = str(candidate)
        if key in seen or not candidate.exists():
            continue
        seen.add(key)
        resolved.append(candidate)
    return resolved


def _empty_preflight(*, sandboxed: bool, explicit_main: Optional[str]) -> dict[str, Any]:
    """Zero-valued preflight block (jar missing/unreadable, or pre-compute)."""
    return {
        "jar_size": None,
        "entry_count": 0,
        "class_count": 0,
        "newest_class_major": None,
        "native_entry_count": 0,
        "native_entries": [],
        "manifest_class_path_count": 0,
        "suspicious_manifest_keys": [],
        "main_class": explicit_main or None,
        "main_class_source": "explicit" if explicit_main else "none",
        "embedded_jar_count": 0,
        "embedded_jars": [],
        # Expected value before launch; the actual outcome is reported
        # post-run in the top-level ``network_isolation`` field.
        "network_isolation": "none-process-env-only" if sandboxed else None,
        "warnings": [],
    }


def _preflight_facts(jar: Path, *, explicit_main: Optional[str], sandboxed: bool) -> dict[str, Any]:
    """Static preflight facts about ``jar``; reads the zip, executes nothing.

    Entry names come from ``ziputil.normalize_entry_name`` and the class
    magic from ``classfile.MAGIC`` — no zip parsing is reimplemented here.
    The newest class major is read from each class entry's 8-byte header
    only (magic + minor + major); malformed entries are skipped.
    """
    facts = _empty_preflight(sandboxed=sandboxed, explicit_main=explicit_main)
    try:
        facts["jar_size"] = jar.stat().st_size
    except OSError:
        facts["jar_size"] = None

    manifest = _read_main_manifest(jar)
    manifest_main = manifest.get("main-class", "") or None
    if explicit_main:
        facts["main_class"] = explicit_main
        facts["main_class_source"] = "explicit"
    elif manifest_main:
        facts["main_class"] = manifest_main
        facts["main_class_source"] = "manifest"
    facts["manifest_class_path_count"] = len(manifest.get("class-path", "").split())
    facts["suspicious_manifest_keys"] = sorted(SUSPICIOUS_MANIFEST_KEYS.intersection(manifest))

    warnings: list[str] = []
    try:
        with zipfile.ZipFile(jar) as zf:
            infos = zf.infolist()
            facts["entry_count"] = len(infos)
            newest_major: Optional[int] = None
            for info in infos:
                if info.is_dir():
                    continue
                norm = ziputil.normalize_entry_name(info.filename)
                lower = norm.lower()
                if lower.endswith(NATIVE_SUFFIXES):
                    facts["native_entry_count"] += 1
                    if len(facts["native_entries"]) < PREFLIGHT_LIST_CAP:
                        facts["native_entries"].append(norm)
                if lower.endswith(".jar"):
                    facts["embedded_jar_count"] += 1
                    if len(facts["embedded_jars"]) < PREFLIGHT_LIST_CAP:
                        facts["embedded_jars"].append(norm)
                if not norm.endswith(".class"):
                    continue
                facts["class_count"] += 1
                if ziputil.is_zip_encrypted(info):
                    continue
                try:
                    with zf.open(info, "r") as handle:
                        head = handle.read(8)
                except (OSError, RuntimeError, zipfile.BadZipFile):
                    continue
                if len(head) == 8 and struct.unpack_from(">I", head, 0)[0] == classfile.MAGIC:
                    major = struct.unpack_from(">H", head, 6)[0]
                    if newest_major is None or major > newest_major:
                        newest_major = major
            facts["newest_class_major"] = newest_major
    except (OSError, zipfile.BadZipFile):
        warnings.append("unreadable jar (not a valid zip)")

    if facts["native_entry_count"]:
        warnings.append(
            f"native libraries present: {facts['native_entry_count']} "
            "(can execute native code via JNI)"
        )
    if facts["embedded_jar_count"]:
        warnings.append(f"embedded jars: {facts['embedded_jar_count']}")
    if facts["jar_size"] is not None and facts["jar_size"] > LARGE_JAR_BYTES:
        warnings.append(f"jar > 100MB: {facts['jar_size']} bytes")
    if facts["suspicious_manifest_keys"]:
        warnings.append("suspicious manifest keys: " + ", ".join(facts["suspicious_manifest_keys"]))
    if facts["main_class_source"] == "none":
        warnings.append("no Main-Class (module jar?)")
    facts["warnings"] = warnings
    return facts


_SECRET_KEY_RE = re.compile(
    r"(password|passwd|pwd|token|secret|api[-_]?key|credential)", re.IGNORECASE
)


def _sanitize_argv(argv: list[str]) -> list[str]:
    """Copy argv with secret-looking values redacted for the report."""
    out: list[str] = []
    redact_next = False
    for arg in argv:
        text = str(arg)
        if redact_next:
            out.append("[redacted]")
            redact_next = False
            continue
        if "=" in text:
            key, _, _value = text.partition("=")
            # -javaagent:<jar>=<out_dir> is not a secret-bearing option.
            if _SECRET_KEY_RE.search(key) and not key.lower().startswith("-javaagent"):
                out.append(f"{key}=[redacted]")
                continue
        elif _SECRET_KEY_RE.search(text):
            redact_next = True
        out.append(text)
    return out


def _build_agent_jar(javac: Path, work_dir: Path) -> Path:
    """Compile the dump agent as a named module and package it as an agent jar.

    JDK 21's javac no longer resolves java.instrument from the unnamed
    module, so the agent ships as module xtrax.dump (xtrax/java/module-info.java
    + xtrax/java/xtrax/dumpagent/XtraxDumpAgent.java).
    """
    module_info = paths.JAVA_HELPER_DIR / "xtrax.dump" / "module-info.java"
    agent_file = paths.JAVA_HELPER_DIR / "xtrax.dump" / "xtrax" / "dumpagent" / AGENT_SOURCE_NAME
    sources = [module_info, agent_file]
    for src in sources:
        if not src.is_file():
            raise FileNotFoundError(f"agent source not found: {src}")
    classes_dir = work_dir / "classes"
    classes_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [
            str(javac),
            "--module-path",
            str(javac.parent.parent / "jmods"),
            "--module-source-path",
            str(paths.JAVA_HELPER_DIR),
            "-d",
            str(classes_dir),
            "--module",
            "xtrax.dump",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        timeout=COMPILE_TIMEOUT_S,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"javac failed ({proc.returncode}): {_tail(proc.stdout)}")
    agent_jar = work_dir / "xtrax-dump-agent.jar"
    manifest = (
        "Manifest-Version: 1.0\r\n"
        "Premain-Class: xtrax.dumpagent.XtraxDumpAgent\r\n"
        "Agent-Class: xtrax.dumpagent.XtraxDumpAgent\r\n"
        "Can-Retransform-Classes: true\r\n"
        "\r\n"
    )
    with zipfile.ZipFile(agent_jar, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("META-INF/MANIFEST.MF", manifest)
        # --module compile nests classes under <module>/; agent jars need
        # them at the jar root (Premain-Class lookup is classpath-based).
        module_dir = classes_dir / "xtrax.dump"
        root = module_dir if module_dir.is_dir() else classes_dir
        class_files = sorted(p for p in root.rglob("*.class") if p.is_file())
        for class_file in class_files:
            arcname = class_file.relative_to(root).as_posix()
            zf.write(class_file, arcname)
    return agent_jar


def _list_dumped(out_dir: Path) -> list[str]:
    if not out_dir.is_dir():
        return []
    names = [
        p.relative_to(out_dir).as_posix()[: -len(".class")]
        for p in out_dir.rglob("*.class")
        if p.is_file()
    ]
    return sorted(names)


def dump_jar(
    jar: Path | str,
    *,
    out_dir: Optional[Path | str] = None,
    timeout_s: int = 60,
    main_class: Optional[str] = None,
    extra_args: tuple[str, ...] = (),
    java_exe: Optional[str | Path] = None,
    sandboxed: bool = True,
    max_memory_mb: int = 512,
    require_ack: bool = False,
    ack: bool = False,
) -> dict[str, Any]:
    """Run ``jar``'s main class under the dump agent and list dumped classes.

    Report shape: {version, stage: "dump", jar, ok, dumped, dumped_count,
    seconds, out_dir, agent_jar, main_class, returncode, timed_out,
    output_tail, error?, note?, argv, cwd, failure, partial,
    classpath_added, sandboxed, network_isolation, preflight,
    preflight_warnings}. ``dumped`` holds slash paths without the
    ``.class`` suffix. ``ok`` is ``dumped_count > 0 and no error``.
    ``partial`` is true when ``dumped_count > 0`` and an error is present.
    ``failure`` is None on success, else one of "no-main",
    "java-missing", "agent-build-failed", "target-crash", "timeout",
    "jar-missing", "run-error", "preflight". ``argv`` is the sanitized
    command actually run ([] when no run was attempted); ``cwd`` is the
    working directory used for that run (None when no run was attempted).

    Preflight gate: ``preflight`` holds static facts gathered before any
    launch and ``preflight_warnings`` the warnings derived from them.
    Warnings never block by themselves; only with ``require_ack=True``
    and ``ack=False`` does a non-empty warnings list refuse the launch
    (``failure="preflight"``, no run attempted). Both params default
    False, so default behaviour is unchanged.
    """
    started = time.monotonic()
    jar_path = Path(jar).expanduser().resolve()
    # Audit XT-08: temp dirs owned by this call are removed in the finally
    # below; an explicit out_dir is caller-owned and is never deleted.
    owned_temps: list[Path] = []
    if out_dir is not None:
        out_path = Path(out_dir).expanduser().resolve()
    else:
        _dump_tmp = Path(tempfile.mkdtemp(prefix="xtrax-dump-"))
        owned_temps.append(_dump_tmp)
        out_path = (_dump_tmp / "classes").resolve()
    report: dict[str, Any] = {
        "version": DUMP_VERSION,
        "stage": "dump",
        "jar": str(jar_path),
        "ok": False,
        "dumped": [],
        "dumped_count": 0,
        "seconds": 0.0,
        "out_dir": str(out_path),
        "agent_jar": None,
        "main_class": main_class,
        "returncode": None,
        "timed_out": False,
        "output_tail": "",
        "sandboxed": bool(sandboxed),
        "network_isolation": None,
        "argv": [],
        "cwd": None,
        "failure": None,
        "partial": False,
        "classpath_added": [],
        "preflight": _empty_preflight(sandboxed=sandboxed, explicit_main=main_class),
        "preflight_warnings": [],
    }
    if not sandboxed:
        report["note"] = "unsandboxed"

    def finish() -> dict[str, Any]:
        dumped = _list_dumped(out_path)
        report["dumped"] = dumped
        report["dumped_count"] = len(dumped)
        has_error = "error" in report
        report["ok"] = bool(dumped) and not has_error
        report["partial"] = bool(dumped) and has_error
        if has_error and report["failure"] is None:
            if report["timed_out"]:
                report["failure"] = "timeout"
            elif report["returncode"] not in (0, None):
                report["failure"] = "target-crash"
        report["seconds"] = round(time.monotonic() - started, 3)
        # Audit XT-08: owned temp dirs (default out_dir, agent build dir)
        # are removed here on every finish() path; caller-owned out_dir
        # is never listed in owned_temps.
        for _tmp in owned_temps:
            try:
                shutil.rmtree(_tmp, ignore_errors=True)
            except Exception:
                pass
        return report

    if not jar_path.is_file():
        report["error"] = f"jar not found: {jar_path}"
        report["failure"] = "jar-missing"
        return finish()

    preflight = _preflight_facts(jar_path, explicit_main=main_class, sandboxed=sandboxed)
    report["preflight"] = preflight
    report["preflight_warnings"] = preflight["warnings"]
    if require_ack and not ack and preflight["warnings"]:
        report["error"] = "preflight warnings require acknowledgement: " + "; ".join(
            preflight["warnings"]
        )
        report["failure"] = "preflight"
        return finish()

    resolved_main = main_class or _discover_main_class(jar_path)
    report["main_class"] = resolved_main
    if not resolved_main:
        report["error"] = "no Main-Class; pass main_class"
        if _has_module_info(jar_path):
            report["error"] += (
                "; jar has module-info.class but no Main-Class — "
                "module main class is not derived, pass main_class explicitly"
            )
        report["failure"] = "no-main"
        return finish()

    java = _resolve_java(java_exe)
    if java is None or not Path(java).is_file():
        report["error"] = "java executable not found"
        report["failure"] = "java-missing"
        return finish()
    javac = _resolve_javac(java)
    if javac is None or not Path(javac).is_file():
        report["error"] = "javac executable not found"
        report["failure"] = "java-missing"
        return finish()

    agent_tmp = Path(tempfile.mkdtemp(prefix="xtrax-agent-"))
    owned_temps.append(agent_tmp)
    try:
        agent_jar = _build_agent_jar(javac, agent_tmp)
    except Exception as exc:  # noqa: BLE001 - reported, never raised
        report["error"] = f"{type(exc).__name__}: {exc}"
        report["failure"] = "agent-build-failed"
        return finish()
    report["agent_jar"] = str(agent_jar)

    try:
        out_path.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        report["error"] = f"cannot create out_dir {out_path}: {exc}"
        report["failure"] = "run-error"
        return finish()

    classpath_added = _discover_classpath(jar_path)
    report["classpath_added"] = [str(p) for p in classpath_added]
    classpath = os.pathsep.join([str(jar_path), *[str(p) for p in classpath_added]])

    run_cwd = out_path if sandboxed else Path.cwd()
    report["cwd"] = str(run_cwd)

    cmd = [
        str(java),
        f"-javaagent:{agent_jar}={out_path}",
        "-cp",
        classpath,
        resolved_main,
        *[str(arg) for arg in extra_args],
    ]
    report["argv"] = _sanitize_argv(cmd)
    if sandboxed:
        # Item 21 harness: throwaway cwd (out_path is absolute so dumps are
        # unaffected), scrubbed env, timeout/memory/output caps, kill-tree.
        # cwd must exist; out_path already created above.
        limits = sandbox.SandboxLimits(
            timeout_s=float(timeout_s),
            max_memory_mb=int(max_memory_mb),
        )
        try:
            outcome = sandbox.run_sandboxed(cmd, cwd=out_path, limits=limits)
        except Exception as exc:  # noqa: BLE001 - reported, never raised
            report["error"] = f"{type(exc).__name__}: {exc}"
            report["failure"] = "run-error"
            return finish()
        report["network_isolation"] = outcome.get("network_isolation")
        report["returncode"] = outcome.get("rc")
        report["timed_out"] = bool(outcome.get("timed_out"))
        report["output_tail"] = _tail(
            (outcome.get("stdout_tail") or "") + (outcome.get("stderr_tail") or "")
        )
        if outcome.get("timed_out"):
            report["note"] = "timed_out"
            report["failure"] = "timeout"
            report["error"] = f"target timed out after {timeout_s}s"
        elif outcome.get("error"):
            report["error"] = str(outcome["error"])
            report["failure"] = (
                "target-crash" if outcome.get("rc") not in (0, None) else "run-error"
            )
        elif outcome.get("rc") not in (0, None):
            report["failure"] = "target-crash"
            report["error"] = f"target exited with code {outcome['rc']}"
        return finish()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(run_cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=timeout_s,
        )
        report["returncode"] = proc.returncode
        report["output_tail"] = _tail(proc.stdout)
        if proc.returncode != 0:
            report["failure"] = "target-crash"
            report["error"] = f"target exited with code {proc.returncode}"
    except subprocess.TimeoutExpired as exc:
        report["timed_out"] = True
        report["note"] = "unsandboxed; timed_out"
        report["failure"] = "timeout"
        report["error"] = f"target timed out after {timeout_s}s"
        report["output_tail"] = _tail(getattr(exc, "output", None) or getattr(exc, "stdout", ""))
    except Exception as exc:  # noqa: BLE001 - reported, never raised
        report["error"] = f"{type(exc).__name__}: {exc}"
        report["failure"] = "run-error"
    return finish()
