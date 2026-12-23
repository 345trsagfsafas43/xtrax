"""Pinned real-world fixture fetch script: offline/verify/download contracts."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import urllib.error
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "fetch_fixtures.py"


def load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("fetch_fixtures", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_manifest(tmp_path: Path, fixtures: list[dict]) -> Path:
    path = tmp_path / "download.json"
    path.write_text(
        json.dumps({"version": 1, "dest_dir": "tools/fixtures", "fixtures": fixtures}),
        encoding="utf-8",
    )
    return path


def entry_for(content: bytes, *, fid: str = "sample", url: str = "https://example.invalid/x.jar"):
    return {
        "id": fid,
        "family": "test",
        "url": url,
        "file": fid + ".jar",
        "sha256": hashlib.sha256(content).hexdigest(),
        "size": len(content),
    }


def test_offline_skips_missing_remote_fixture(tmp_path: Path) -> None:
    mod = load_module()
    manifest = write_manifest(tmp_path, [entry_for(b"remote-bytes")])
    report = mod.run(manifest, tmp_path / "dest", offline=True, root=tmp_path)
    assert report["ok"] is True
    assert report["counts"] == {"skipped_offline": 1}
    assert report["fixtures"][0]["status"] == "skipped_offline"
    resolved = json.loads((tmp_path / "dest" / "manifest.json").read_text(encoding="utf-8"))
    assert resolved["fixtures"] == []


def test_download_verifies_hash_and_writes_resolved_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = load_module()
    content = b"remote-jar-content"
    manifest = write_manifest(tmp_path, [entry_for(content)])

    def fake_download(url: str, target: Path, timeout: float) -> None:
        assert url == "https://example.invalid/x.jar"
        target.write_bytes(content)

    monkeypatch.setattr(mod, "_download_to_part", fake_download)
    report = mod.run(manifest, tmp_path / "dest", root=tmp_path)
    assert report["ok"] is True
    assert report["counts"] == {"downloaded": 1}
    dest = tmp_path / "dest" / "sample.jar"
    assert dest.read_bytes() == content
    resolved = json.loads((tmp_path / "dest" / "manifest.json").read_text(encoding="utf-8"))
    assert resolved["fixtures"][0]["sha256"] == hashlib.sha256(content).hexdigest()
    assert resolved["fixtures"][0]["status"] == "downloaded"


def test_download_hash_mismatch_is_error_and_removes_part(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = load_module()
    manifest = write_manifest(tmp_path, [entry_for(b"expected-bytes")])

    def fake_download(url: str, target: Path, timeout: float) -> None:
        target.write_bytes(b"tampered-bytes")

    monkeypatch.setattr(mod, "_download_to_part", fake_download)
    report = mod.run(manifest, tmp_path / "dest", root=tmp_path)
    assert report["ok"] is False
    assert report["fixtures"][0]["status"] == "error"
    assert "sha256 mismatch after download" in report["fixtures"][0]["error"]
    assert not (tmp_path / "dest" / "sample.jar").exists()
    assert not (tmp_path / "dest" / "sample.jar.part").exists()


def test_network_failure_skips_cleanly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = load_module()
    manifest = write_manifest(tmp_path, [entry_for(b"bytes")])

    def fake_download(url: str, target: Path, timeout: float) -> None:
        raise urllib.error.URLError("no route to host")

    monkeypatch.setattr(mod, "_download_to_part", fake_download)
    report = mod.run(manifest, tmp_path / "dest", root=tmp_path)
    assert report["ok"] is True
    assert report["fixtures"][0]["status"] == "skipped_network"


def test_local_fixture_hash_verified(tmp_path: Path) -> None:
    mod = load_module()
    content = b"local-jar"
    local = tmp_path / "corpus" / "sample.jar"
    local.parent.mkdir(parents=True)
    local.write_bytes(content)
    manifest = write_manifest(
        tmp_path,
        [
            {
                "id": "local-sample",
                "family": "branchlock",
                "local_path": "corpus/sample.jar",
                "sha256": hashlib.sha256(content).hexdigest(),
                "size": len(content),
            }
        ],
    )
    report = mod.run(manifest, tmp_path / "dest", offline=True, root=tmp_path)
    assert report["ok"] is True
    assert report["fixtures"][0]["status"] == "present"

    bad = write_manifest(
        tmp_path,
        [
            {
                "id": "local-sample",
                "family": "branchlock",
                "local_path": "corpus/sample.jar",
                "sha256": "0" * 64,
            }
        ],
    )
    failed = mod.run(bad, tmp_path / "dest", offline=True, root=tmp_path)
    assert failed["ok"] is False
    assert failed["fixtures"][0]["status"] == "error"


def test_existing_wrong_hash_errors_offline(tmp_path: Path) -> None:
    mod = load_module()
    manifest = write_manifest(tmp_path, [entry_for(b"right")])
    dest = tmp_path / "dest"
    dest.mkdir()
    (dest / "sample.jar").write_bytes(b"wrong")
    report = mod.run(manifest, dest, offline=True, root=tmp_path)
    assert report["ok"] is False
    assert report["fixtures"][0]["status"] == "error"
    assert "sha256 mismatch" in report["fixtures"][0]["error"]
