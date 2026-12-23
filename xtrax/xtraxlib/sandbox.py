"""Sandboxed run harness for executing an untrusted jar ``main``.

This is the run primitive the upcoming dump stage will use to execute a
jar's ``main`` method in order to dump its classes. The jar is untrusted
by definition: the whole point of dumping it is that its contents are not
known in advance, and Java bytecode in a ``main`` method is arbitrary code
with the full privileges of the user account that launched it.

Threat model
------------
The target is assumed hostile. It may try to:

* run forever (a busywait or a ``while (true)`` loop in ``main``);
* allocate unbounded memory until the host machine swaps or dies;
* flood stdout/stderr until the parent process OOMs buffering it;
* read secrets out of the parent process environment (API keys, tokens,
  ``XTRAX_*`` configuration, cloud credentials, ...);
* write into, read from, or delete files in whatever directory it happens
  to be launched in;
* reach the network (beaconing, exfiltration, fetching a second stage).

What this module enforces
-------------------------
* **Wall-clock timeout.** A poll loop watches the child; on expiry the
  whole process tree is killed (descendants snapshotted and terminated
  deepest-first on Windows, ``taskkill /T /F`` as fallback there, process
  group kill on POSIX) and ``timed_out`` is reported. ``taskkill`` alone
  took ~3.4 s per invocation on the reference host, which would blow the
  timeout budget, hence the snapshot path.
* **Memory cap (Windows).** The child's working set is polled via psapi
  ``GetProcessMemoryInfo``; exceeding ``max_memory_mb`` kills the tree and
  reports ``memory limit exceeded``. This is best-effort polling, not a
  hard reservation: a fast allocation spike between polls (default every
  50 ms) can overshoot before the next sample sees it. On POSIX the
  working set is not polled here and memory is not enforced by this
  module.
* **Output cap.** Stdout and stderr are redirected to temp files (never
  ``PIPE`` buffers in the parent, so a noisy jar cannot OOM the parent).
  Their combined byte count is polled; exceeding ``max_output_bytes``
  kills the tree. Only a tail (last ``min(max_output_bytes, 65536)``
  bytes per stream) is read back into the result dict.
* **Environment hygiene.** The child environment is built from scratch
  from an allowlist (``PATH``, ``SystemRoot``, ``TEMP``, ``TMP``,
  ``JAVA_HOME``) plus explicit ``env_extra`` entries. Nothing else is
  copied, so parent secrets cannot leak by being "copied then deleted"
  incompletely. ``TEMP``/``TMP`` default to the sandbox working directory
  when absent from the parent environment.
* **Throwaway working directory.** Unless ``cwd`` is given, the child runs
  in a fresh ``tempfile.mkdtemp(prefix="xtrax-sandbox-")`` directory that
  is removed afterwards (``shutil.rmtree(..., ignore_errors=True)``), so
  files the target drops do not land in the repo or the caller's cwd.

What this module does NOT enforce
---------------------------------
* **Network isolation: none.** ``network_isolation`` in the result is
  honestly ``"none-process-env-only"``. ``deny_network=True`` is recorded
  in the limits but cannot be enforced from stdlib Python on Windows
  without AppContainer / Job Objects with firewall rules or a non-Windows
  sandbox; setting it here does not block a socket. Do not rely on it as a
  network control. (Injecting e.g. ``-Djava.net.useSystemProxies=false``
  into a Java launch would not deny network access either, so it is not
  done and not claimed.)
* **Filesystem isolation.** The child runs as the same user and can read
  or write any path that user can, including the repo and any keys in
  the profile. The throwaway cwd and the scrubbed environment reduce
  accidents; they are not a security boundary against a hostile jar.
* **CPU limits.** Only wall-clock time is bounded.

Operational notes
-----------------
* Never run this with admin/sudo privileges: the child would inherit
  them, and a hostile ``main`` then owns the machine.
* Never point ``cwd`` (or ``env_extra`` ``TEMP``) at a directory that
  holds keys; point it at the default throwaway directory instead.
* Children that spawn detached grandchildren holding the output files or
  the working directory open can make cleanup leave the temp directory
  behind (cleanup is ``ignore_errors=True`` by design).
* Stdlib only; no new dependencies.
"""

from __future__ import annotations

import ctypes
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__all__ = ["SandboxLimits", "run_sandboxed"]

# Per-stream tail read back into the result dict. The full output is in the
# (deleted) temp files; the tail is what diagnostics and dump stages need.
_TAIL_CAP_BYTES = 65536

# Poll cadence for timeout / memory / output checks.
_POLL_INTERVAL_S = 0.05

# Environment variables copied from the parent, if present. Built from
# scratch: anything not listed here (and not in env_extra) does not reach
# the child.
_ENV_ALLOWLIST = ("PATH", "SystemRoot", "TEMP", "TMP", "JAVA_HOME")


@dataclass
class SandboxLimits:
    """Resource limits for one sandboxed run.

    ``deny_network`` is recorded for callers that want to state intent; see
    the module docstring — it is not enforceable here and the result's
    ``network_isolation`` field says so.
    """

    timeout_s: float = 60
    max_memory_mb: int = 512
    max_output_bytes: int = 1_000_000
    deny_network: bool = True


def _validate_limits(limits: SandboxLimits) -> None:
    # Audit XT-13: NaN comparisons are all false, so `<= 0` alone lets a
    # NaN timeout through and the deadline loop never expires.
    try:
        _t = float(limits.timeout_s)
    except (TypeError, ValueError):
        raise ValueError("SandboxLimits.timeout_s must be a finite number") from None
    if not (_t > 0) or _t != _t or _t in (float("inf"), float("-inf")):
        raise ValueError("SandboxLimits.timeout_s must be positive and finite")
    if limits.max_memory_mb <= 0:
        raise ValueError("SandboxLimits.max_memory_mb must be positive")
    if limits.max_output_bytes < 0:
        raise ValueError("SandboxLimits.max_output_bytes must be >= 0")


def _child_env(work_dir: Path, env_extra: dict[str, str] | None) -> dict[str, str]:
    """Build the child environment from scratch (allowlist + env_extra)."""
    # Case-insensitive lookup: Windows env names are case-insensitive and
    # os.environ preserves whatever casing the parent shell used.
    parent = {key.lower(): value for key, value in os.environ.items()}
    env: dict[str, str] = {}
    for name in _ENV_ALLOWLIST:
        value = parent.get(name.lower())
        if value is not None:
            env[name] = value
    for name in ("TEMP", "TMP"):
        env.setdefault(name, str(work_dir))
    if env_extra:
        for key, value in env_extra.items():
            env[str(key)] = str(value)
    return env


def _file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _read_tail(path: Path, byte_budget: int) -> tuple[str, int]:
    """Return (tail text, total byte count) for a captured output file."""
    size = _file_size(path)
    if size == 0 or byte_budget <= 0:
        return "", size
    read_len = min(size, byte_budget)
    try:
        with open(path, "rb") as fh:
            fh.seek(size - read_len)
            data = fh.read(read_len)
    except OSError:
        return "", size
    return data.decode("utf-8", errors="replace"), size


if sys.platform == "win32":  # pragma: no cover - exercised on this host

    class _ProcessMemoryCounters(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_ulong),
            ("PageFaultCount", ctypes.c_ulong),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    class _ProcessEntry32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", ctypes.c_ulong),
            ("cntUsage", ctypes.c_ulong),
            ("th32ProcessID", ctypes.c_ulong),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", ctypes.c_ulong),
            ("cntThreads", ctypes.c_ulong),
            ("th32ParentProcessID", ctypes.c_ulong),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", ctypes.c_ulong),
            ("szExeFile", ctypes.c_wchar * 260),
        ]


def _working_set_bytes(pid: int) -> int | None:
    """Current working set of ``pid`` on Windows, else None (not polled)."""
    if sys.platform != "win32":
        return None
    PROCESS_QUERY_INFORMATION = 0x0400
    PROCESS_VM_READ = 0x0010
    kernel32 = ctypes.windll.kernel32
    psapi = ctypes.windll.psapi
    handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        return None
    try:
        counters = _ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), ctypes.sizeof(counters)):
            return None
        return int(counters.WorkingSetSize)
    finally:
        kernel32.CloseHandle(handle)


def _descendant_pids(root_pid: int) -> list[int]:
    """Descendants of ``root_pid`` (BFS order) via a Toolhelp snapshot."""
    TH32CS_SNAPPROCESS = 0x00000002
    kernel32 = ctypes.windll.kernel32
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snapshot or snapshot == -1:
        return []
    children: dict[int, list[int]] = {}
    entry = _ProcessEntry32W()
    entry.dwSize = ctypes.sizeof(entry)
    try:
        if not kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
            return []
        while True:
            pid = int(entry.th32ProcessID)
            parent = int(entry.th32ParentProcessID)
            if pid:
                children.setdefault(parent, []).append(pid)
            if not kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                break
    finally:
        kernel32.CloseHandle(snapshot)
    order: list[int] = []
    seen = {root_pid}
    queue = [root_pid]
    index = 0
    while index < len(queue):
        current = queue[index]
        index += 1
        for child in children.get(current, []):
            if child not in seen:
                seen.add(child)
                queue.append(child)
                order.append(child)
    return order


def _terminate_pid(pid: int) -> None:
    """TerminateProcess(pid); best-effort, never raises."""
    PROCESS_TERMINATE = 0x0001
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
    if not handle:
        return
    try:
        kernel32.TerminateProcess(handle, 1)
    finally:
        kernel32.CloseHandle(handle)


def _kill_tree(proc: subprocess.Popen[Any]) -> None:
    """Kill ``proc`` and its children; never raises.

    Windows: snapshot descendants first and terminate deepest-first, then
    the root; falls back to ``taskkill /T /F`` if the root is still alive
    after a short grace period. (Blocking on ``taskkill`` measured ~3.4 s
    on the reference host — too slow to honour a 2 s timeout budget.)
    """
    pid = proc.pid
    if sys.platform == "win32":
        try:
            for child_pid in reversed(_descendant_pids(pid)):
                _terminate_pid(child_pid)
        except Exception:
            pass
        if proc.poll() is None:
            try:
                proc.kill()
            except Exception:
                pass
        for _ in range(10):
            if proc.poll() is not None:
                break
            time.sleep(0.05)
        if proc.poll() is None:
            try:
                subprocess.run(
                    ["taskkill", "/T", "/F", "/PID", str(pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
            except Exception:
                pass
            if proc.poll() is None:
                try:
                    proc.kill()
                except Exception:
                    pass
    else:
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def run_sandboxed(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env_extra: dict[str, str] | None = None,
    limits: SandboxLimits | None = None,
    stdin_data: bytes = b"",
) -> dict[str, Any]:
    """Run ``argv`` sandboxed and return a result dict; never raises for
    target problems.

    Raises ``ValueError`` only on programmer errors: empty ``argv`` or
    nonsensical limits. A missing executable, a nonzero exit, a timeout, a
    memory/output-limit kill, and any other child-side failure are all
    reported in the dict, not raised.

    Result keys: ``ok`` (rc 0 and no limit tripped), ``rc`` (int, or None
    if the process never started), ``timed_out``, ``stdout_tail`` /
    ``stderr_tail`` (decoded tail text), ``stdout_bytes`` /
    ``stderr_bytes`` (full byte counts), ``seconds`` (wall clock),
    ``error`` (None, or a string naming the failure), and
    ``network_isolation`` (always ``"none-process-env-only"`` — see the
    module docstring; ``deny_network`` is not enforceable here).
    """
    if not argv:
        raise ValueError("run_sandboxed requires a non-empty argv")
    cmd = [str(a) for a in argv]
    if limits is None:
        limits = SandboxLimits()
    _validate_limits(limits)

    started = time.monotonic()
    temp_dir_str = tempfile.mkdtemp(prefix="xtrax-sandbox-")
    temp_dir = Path(temp_dir_str)
    # Captured-output / stdin files live in the temp dir even when the
    # caller supplies cwd (which we must not delete).
    stdout_path = temp_dir / "stdout.bin"
    stderr_path = temp_dir / "stderr.bin"
    stdin_path = temp_dir / "stdin.bin"

    try:
        timed_out = False
        error: str | None = None
        rc: int | None = None
        try:
            try:
                stdin_path.write_bytes(stdin_data or b"")
            except OSError as exc:
                error = f"failed to stage stdin: {exc}"
                stdin_path.write_bytes(b"")

            env = _child_env(temp_dir, env_extra)
            run_cwd = Path(cwd) if cwd is not None else temp_dir

            stdout_fh = open(stdout_path, "wb")  # noqa: SIM115 - handed to child
            stderr_fh = open(stderr_path, "wb")  # noqa: SIM115 - handed to child
            stdin_fh = open(stdin_path, "rb")  # noqa: SIM115 - handed to child
            try:
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(run_cwd),
                    env=env,
                    stdin=stdin_fh,
                    stdout=stdout_fh,
                    stderr=stderr_fh,
                    start_new_session=sys.platform != "win32",
                    creationflags=(subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0),
                )
            finally:
                stdout_fh.close()
                stderr_fh.close()
                stdin_fh.close()

            deadline = started + float(limits.timeout_s)
            memory_cap = int(limits.max_memory_mb) * 1024 * 1024
            while True:
                done_rc = proc.poll()
                if done_rc is not None:
                    rc = done_rc
                    break
                now = time.monotonic()
                if now >= deadline:
                    timed_out = True
                    error = f"timeout after {limits.timeout_s}s"
                    _kill_tree(proc)
                    break
                total_out = _file_size(stdout_path) + _file_size(stderr_path)
                if total_out > limits.max_output_bytes:
                    error = f"output limit exceeded: {total_out} bytes > {limits.max_output_bytes}"
                    _kill_tree(proc)
                    break
                working_set = _working_set_bytes(proc.pid)
                if working_set is not None and working_set > memory_cap:
                    error = (
                        f"memory limit exceeded: working set {working_set} bytes > "
                        f"{memory_cap} bytes ({limits.max_memory_mb} MB)"
                    )
                    _kill_tree(proc)
                    break
                time.sleep(_POLL_INTERVAL_S)

            try:
                rc = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                _kill_tree(proc)
                try:
                    rc = proc.wait(timeout=5)
                except Exception:
                    rc = proc.poll()
            # Audit XT-13: final output check after exit — a burst written
            # just before the process exited can evade the poll-loop cap.
            if error is None:
                _final_out = _file_size(stdout_path) + _file_size(stderr_path)
                if _final_out > limits.max_output_bytes:
                    error = f"output limit exceeded: {_final_out} bytes > {limits.max_output_bytes}"
        except (OSError, ValueError) as exc:
            # Target problem (missing executable, bad cwd, ...) — report, don't
            # raise. ValueError here can come from Popen arg validation.
            if error is None:
                error = str(exc)

        tail_budget = max(0, min(int(limits.max_output_bytes), _TAIL_CAP_BYTES))
        stdout_tail, stdout_bytes = _read_tail(stdout_path, tail_budget)
        stderr_tail, stderr_bytes = _read_tail(stderr_path, tail_budget)

        result: dict[str, Any] = {
            "ok": bool(rc == 0 and not timed_out and error is None),
            "rc": rc,
            "timed_out": timed_out,
            "stdout_tail": stdout_tail,
            "stderr_tail": stderr_tail,
            "stdout_bytes": stdout_bytes,
            "stderr_bytes": stderr_bytes,
            "seconds": round(time.monotonic() - started, 3),
            "error": error,
            "network_isolation": "none-process-env-only",
        }
        return result
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
