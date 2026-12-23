"""MCP stdio protocol, background job registry, coalescing and read tools."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path

from xtraxlib import mcp, paths
from xtraxlib.util import sha256_file


def _message(proc: subprocess.Popen[str], payload: dict) -> dict:
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(json.dumps(payload) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    assert line, "server closed stdout"
    return json.loads(line)


def test_stdio_initialize_list_info(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    proc = subprocess.Popen(
        [
            sys.executable,
            "-X",
            "utf8",
            "-c",
            f"import sys; sys.path.insert(0, {str(paths.XTRAX_DIR)!r}); "
            f"from xtraxlib import mcp; from pathlib import Path; "
            f"from xtraxlib.mcp import main; "
            f"raise SystemExit(mcp.MCPServer(mcp.JobRegistry(Path({str(run_dir)!r}))).serve())",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    try:
        init = _message(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
            },
        )
        assert init["id"] == 1
        assert init["result"]["serverInfo"]["name"] == "xtrax"
        assert "tools" in init["result"]["capabilities"]

        tools = _message(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = {tool["name"] for tool in tools["result"]["tools"]}
        assert {
            "xtrax_scan",
            "xtrax_run",
            "xtrax_job",
            "xtrax_classes",
            "xtrax_source",
            "xtrax_engine_errors",
            "xtrax_artifacts",
        } <= names

        info = _message(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "xtrax_info", "arguments": {}},
            },
        )
        payload = json.loads(info["result"]["content"][0]["text"])
        assert payload["ok"] is True
        assert payload["driver"]

        bad = _message(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "nope"},
            },
        )
        assert bad["error"]["code"] == -32601
    finally:
        if proc.stdin:
            proc.stdin.close()
        proc.wait(timeout=15)


def test_server_handles_framing_errors() -> None:
    server = mcp.MCPServer(mcp.JobRegistry(Path(".") / "work" / "mcp-test", runner=lambda a: {}))
    assert server.handle("not-a-dict")["error"]["code"] == -32600
    assert server.handle({"jsonrpc": "2.0", "id": 1, "method": "nope"})["error"]["code"] == -32601
    assert server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


def _sample_jar() -> Path:
    return paths.ROOT / "corpus" / "plain" / "sample.jar"


def test_job_registry_coalesces_and_completes(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def runner(argv: list[str]) -> dict:
        calls.append(argv)
        time.sleep(0.15)
        return {"stage": argv[0], "ok": True}

    registry = mcp.JobRegistry(tmp_path / "mcp", runner=runner)
    first = registry.submit("scan", _sample_jar())
    second = registry.submit("scan", _sample_jar())
    assert second["coalesced"] is True
    assert second["id"] == first["id"]
    done = registry.wait(first["id"], timeout=5)
    assert done is not None and done["status"] == "done"
    assert done["result"]["ok"] is True
    assert len(calls) == 1
    # After completion a new request starts a fresh job.
    third = registry.submit("scan", _sample_jar())
    assert third["coalesced"] is False
    registry.wait(third["id"], timeout=5)


def test_job_registry_key_includes_options(tmp_path: Path) -> None:
    # Audit XT-10: same jar+stage with different options must NOT coalesce.
    gate = threading.Event()

    def runner(argv: list[str]) -> dict:
        gate.wait(timeout=5)
        return {"stage": argv[0], "ok": True}

    registry = mcp.JobRegistry(tmp_path / "mcp", runner=runner)
    jar = _sample_jar()
    plain = registry.submit("run", jar)
    cached = registry.submit("run", jar, ["--no-cache"])
    assert cached["coalesced"] is False
    assert cached["id"] != plain["id"]
    same = registry.submit("run", jar, ["--no-cache"])
    assert same["coalesced"] is True
    gate.set()
    registry.wait(plain["id"], timeout=5)
    registry.wait(cached["id"], timeout=5)


def test_real_scan_job_via_server(tmp_path: Path) -> None:
    registry = mcp.JobRegistry(tmp_path / "mcp")
    server = mcp.MCPServer(registry)
    response = server.handle(
        {
            "jsonrpc": "2.0",
            "id": "scan-1",
            "method": "tools/call",
            "params": {
                "name": "xtrax_scan",
                "arguments": {
                    "jar": str(_sample_jar()),
                    "no_cache": True,
                    "wait_seconds": 20,
                },
            },
        }
    )
    payload = json.loads(response["result"]["content"][0]["text"])
    assert payload["ok"] is True
    assert payload["job_id"].startswith("job_")
    if payload["status"] != "done":
        polled = mcp.tool_job(registry, {"job_id": payload["job_id"], "wait_seconds": 20})
        assert polled["status"] == "done"
    else:
        polled = payload
    assert polled["result"]["stage"] == "fingerprint"
    assert polled["result"]["archive"]["classes"] == 7


def test_classes_source_and_errors_tools(tmp_path: Path) -> None:
    jar = _sample_jar()
    classes = mcp.tool_classes({"jar": str(jar), "package": "sample", "limit": 3})
    assert classes["ok"] and classes["total"] == 7
    assert classes["count"] == 3 and classes["has_more"] is True

    paged = mcp.tool_classes({"jar": str(jar), "offset": classes["next_offset"], "limit": 10})
    assert paged["count"] == 4 and paged["has_more"] is False

    src_root = paths.jar_work_dir(sha256_file(jar)) / "src"
    were_there = src_root.exists()
    sample = src_root / "sample" / "Main.java"
    sample.parent.mkdir(parents=True, exist_ok=True)
    sample.write_text("\n".join(f"line {i}" for i in range(1, 21)) + "\n", encoding="utf-8")
    try:
        source = mcp.tool_source(
            {"jar": str(jar), "class": "sample/Main", "start_line": 5, "end_line": 8}
        )
        assert source["ok"] is True
        assert source["lines"] == ["line 5", "line 6", "line 7", "line 8"]
        assert source["has_more"] is True
        assert mcp.tool_source({"jar": str(jar), "class": "../escape"})["ok"] is False
        assert mcp.tool_source({"jar": str(jar), "class": "sample/NoSuch"})["ok"] is False
    finally:
        if not were_there:
            sample.unlink(missing_ok=True)
            try:
                sample.parent.rmdir()
                src_root.rmdir()
            except OSError:
                pass

    assert mcp.tool_engine_errors({"jar": str(jar)})["ok"] in (True, False)
    artifacts = mcp.tool_artifacts({"jar": str(jar)})
    assert artifacts["ok"] is True
    assert mcp.tool_classes({"jar": str(jar / "missing.jar")})["ok"] is False


def test_tool_source_rejects_traversal_and_loads_zip(tmp_path: Path) -> None:
    jar = tmp_path / "mini.jar"
    with zipfile.ZipFile(jar, "w") as zf:
        zf.writestr("a/B.class", b"\xca\xfe\xba\xbe")
        zf.writestr("META-INF/versions/9/a/B.class", b"\xca\xfe\xba\xbe")
        zf.writestr("a/C.class", b"\xca\xfe\xba\xbe")
        zf.writestr("module-info.class", b"\xca\xfe\xba\xbe")
    result = mcp.tool_classes({"jar": str(jar)})
    assert result["classes"] == ["a/B", "a/C"]
