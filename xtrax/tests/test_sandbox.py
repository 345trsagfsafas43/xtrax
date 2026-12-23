"""Sandbox harness checks for ``xtraxlib.sandbox``.

The network-isolation report field is asserted loosely on purpose: some key
containing ``network`` must exist and be a string, but its exact name and
value are the implementation's to state honestly.
"""

from __future__ import annotations

import sys

import pytest

sandbox = pytest.importorskip("xtraxlib.sandbox")


def test_benign_command() -> None:
    result = sandbox.run_sandboxed([sys.executable, "-c", "print('hi')"])
    assert result["ok"] is True
    assert "hi" in result["stdout_tail"]
    network_values = [v for k, v in result.items() if "network" in k.lower()]
    assert network_values, "result must carry a network-isolation field"
    assert all(isinstance(v, str) for v in network_values)


def test_timeout_kills() -> None:
    limits = sandbox.SandboxLimits(timeout_s=2)
    result = sandbox.run_sandboxed(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        limits=limits,
    )
    assert result["timed_out"] is True
    assert result["seconds"] < 15
    assert result["ok"] is False


def test_env_hygiene(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XTRAX_SECRET_TEST", "leakme")
    result = sandbox.run_sandboxed(
        [sys.executable, "-c", "import os; print(os.environ.get('XTRAX_SECRET_TEST'))"]
    )
    assert result["ok"] is True
    assert "leakme" not in result["stdout_tail"]
    assert "None" in result["stdout_tail"]


def test_missing_executable_report() -> None:
    result = sandbox.run_sandboxed(["definitely-not-a-real-exe-xyz"])
    assert isinstance(result, dict)
    assert result["ok"] is False
    detail = result.get("error") or result.get("reason")
    assert isinstance(detail, str) and detail
