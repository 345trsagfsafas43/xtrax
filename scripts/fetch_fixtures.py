#!/usr/bin/env python3
"""Fetch and verify the pinned real-world matrix fixtures.

Reads ``corpus/matrix/download.json`` (the lock manifest), downloads missing
remote jars into the gitignored ``tools/fixtures/`` directory (or
``--dest-dir``), verifies every file's sha256 against the pin, and writes a
resolved ``manifest.json`` in the destination directory recording each fixture
by path and hash.

Behaviour:
  * Existing files with the pinned hash are reused without touching the network.
  * Existing files with a wrong hash are re-downloaded when online, or reported
    as errors when offline / verify-only.
  * ``--offline`` never opens a socket: missing remote fixtures are reported as
    ``skipped_offline`` and the command exits 0.
  * Network failures (no route, DNS, timeout, HTTP error) are reported as
    ``skipped_network`` and exit 0; the fixture is simply absent, not corrupt.
  * Hash mismatches after download and corrupt local fixtures are errors and
    exit 1.

Output: one JSON object on stdout with per-fixture status and counts.

Usage:
  python scripts/fetch_fixtures.py [--offline] [--verify-only]
      [--manifest PATH] [--dest-dir PATH] [--timeout SECONDS]
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = ROOT / "corpus" / "matrix" / "download.json"
CHUNK_SIZE = 1024 * 1024


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def load_manifest(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or not isinstance(data.get("fixtures"), list):
        raise ValueError(f"{path}: manifest must be an object with a fixtures list")
    return data


def _download_to_part(url: str, target: Path, timeout: float) -> None:
    """Stream ``url`` into ``target`` (a .part path)."""
    request = urllib.request.Request(url, headers={"User-Agent": "xtrax-fixtures/1"})
    with urllib.request.urlopen(request, timeout=timeout) as response, target.open("wb") as out:
        while True:
            chunk = response.read(CHUNK_SIZE)
            if not chunk:
                break
            out.write(chunk)
    # The caller re-hashes the finished file from disk before the atomic
    # replace, so a partial or truncated body can never be accepted.


def fetch_fixture(
    entry: dict[str, Any],
    root: Path,
    dest_dir: Path,
    *,
    offline: bool,
    verify_only: bool,
    timeout: float,
) -> dict[str, Any]:
    fid = str(entry.get("id") or "")
    expected = str(entry.get("sha256") or "").lower()
    if not fid or len(expected) != 64:
        return {"id": fid, "status": "error", "error": "manifest entry needs id and sha256"}
    family = entry.get("family")
    local_path = entry.get("local_path")
    url = entry.get("url")

    if local_path:
        path = (root / str(local_path)).resolve()
        if not path.is_file():
            return {
                "id": fid,
                "family": family,
                "status": "error",
                "path": str(path),
                "error": "local fixture missing",
            }
        actual = sha256_file(path)
        if actual != expected:
            return {
                "id": fid,
                "family": family,
                "status": "error",
                "path": str(path),
                "sha256": actual,
                "error": f"sha256 mismatch: expected {expected}",
            }
        return {
            "id": fid,
            "family": family,
            "status": "present",
            "path": str(path),
            "sha256": actual,
            "size": path.stat().st_size,
            "source": "local",
        }

    if not url:
        return {"id": fid, "family": family, "status": "error", "error": "entry has no url"}
    filename = str(entry.get("file") or (fid + ".jar"))
    path = dest_dir / filename
    expected_size = entry.get("size")

    if path.is_file():
        actual = sha256_file(path)
        if actual == expected:
            if expected_size is not None and path.stat().st_size != int(expected_size):
                return {
                    "id": fid,
                    "family": family,
                    "status": "error",
                    "path": str(path),
                    "sha256": actual,
                    "error": f"size mismatch: expected {expected_size}",
                }
            return {
                "id": fid,
                "family": family,
                "status": "present",
                "path": str(path),
                "sha256": actual,
                "size": path.stat().st_size,
                "source": "cache",
            }
        if offline or verify_only:
            return {
                "id": fid,
                "family": family,
                "status": "error",
                "path": str(path),
                "sha256": actual,
                "error": f"sha256 mismatch: expected {expected}",
            }
    elif offline or verify_only:
        return {
            "id": fid,
            "family": family,
            "status": "skipped_offline" if offline else "missing",
            "path": str(path),
            "sha256": expected,
            "url": url,
        }

    dest_dir.mkdir(parents=True, exist_ok=True)
    part = path.with_name(path.name + ".part")
    try:
        _download_to_part(str(url), part, timeout)
    except (
        urllib.error.URLError,
        urllib.error.HTTPError,
        http.client.HTTPException,
        TimeoutError,
        OSError,
    ) as exc:
        try:
            part.unlink()
        except OSError:
            pass
        return {
            "id": fid,
            "family": family,
            "status": "skipped_network",
            "path": str(path),
            "sha256": expected,
            "url": url,
            "error": f"{type(exc).__name__}: {exc}",
        }

    actual = sha256_file(part)
    if actual != expected:
        try:
            part.unlink()
        except OSError:
            pass
        return {
            "id": fid,
            "family": family,
            "status": "error",
            "path": str(path),
            "sha256": actual,
            "error": f"sha256 mismatch after download: expected {expected}",
        }
    if expected_size is not None and part.stat().st_size != int(expected_size):
        actual_size = part.stat().st_size
        try:
            part.unlink()
        except OSError:
            pass
        return {
            "id": fid,
            "family": family,
            "status": "error",
            "path": str(path),
            "sha256": actual,
            "error": f"size mismatch after download: expected {expected_size}, got {actual_size}",
        }
    os.replace(part, path)
    return {
        "id": fid,
        "family": family,
        "status": "downloaded",
        "path": str(path),
        "sha256": actual,
        "size": path.stat().st_size,
        "source": "download",
    }


def run(
    manifest_path: Path,
    dest_dir: Path,
    *,
    offline: bool = False,
    verify_only: bool = False,
    timeout: float = 120.0,
    root: Path = ROOT,
) -> dict[str, Any]:
    manifest = load_manifest(manifest_path)
    results = [
        fetch_fixture(
            entry,
            root,
            dest_dir,
            offline=offline,
            verify_only=verify_only,
            timeout=timeout,
        )
        for entry in manifest["fixtures"]
    ]
    counts: dict[str, int] = {}
    for item in results:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    ok = not any(item["status"] in ("error", "missing") for item in results)
    report: dict[str, Any] = {
        "ok": ok,
        "manifest": str(manifest_path),
        "dest_dir": str(dest_dir),
        "offline": offline,
        "verify_only": verify_only,
        "counts": counts,
        "fixtures": results,
    }
    dest_dir.mkdir(parents=True, exist_ok=True)
    resolved = {
        "version": 1,
        "generated_by": "scripts/fetch_fixtures.py",
        "manifest": str(manifest_path),
        "fixtures": [
            {
                key: item[key]
                for key in ("id", "family", "path", "sha256", "size", "status")
                if key in item
            }
            for item in results
            if item["status"] in ("present", "downloaded")
        ],
    }
    (dest_dir / "manifest.json").write_text(json.dumps(resolved, indent=2) + "\n", encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--dest-dir", type=Path, default=None)
    parser.add_argument("--offline", action="store_true", help="never open a network connection")
    parser.add_argument(
        "--verify-only", action="store_true", help="verify local files without downloading"
    )
    parser.add_argument("--timeout", type=float, default=120.0)
    args = parser.parse_args(argv)
    manifest_path = args.manifest.resolve()
    try:
        manifest = load_manifest(manifest_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1
    if args.dest_dir is not None:
        dest_dir = args.dest_dir.resolve()
    else:
        dest_dir = (ROOT / str(manifest.get("dest_dir") or "tools/fixtures")).resolve()
    report = run(
        manifest_path,
        dest_dir,
        offline=args.offline,
        verify_only=args.verify_only,
        timeout=args.timeout,
    )
    print(json.dumps(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
