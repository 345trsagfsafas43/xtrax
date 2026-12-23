#!/usr/bin/env python3
"""Fetch lawfully redistributable wild-corpus jars pinned in a lock file.

Reads ``corpus/matrix/wild.json`` (the lock), downloads missing jars into
``tools/wild/`` (or ``--dest``), verifies every file's sha256 (and size when
pinned) against the lock, and prints one status line per fixture.

Lock format (``wild.json``)::

    {
      "version": 1,
      "fixtures": [
        {
          "id": "example",
          "url": "https://example.invalid/example.jar",
          "sha256": "<64 hex chars>",
          "size": 12345,
          "dest": "example.jar"
        }
      ]
    }

Entries must be added only from lawfully redistributable / public sources.
Do not pin a jar you do not have the right to redistribute, and do not
invent URLs or hashes: pin only a file you have already downloaded,
hashed, and checked. The shipped lock is an empty starting point::

    {"version": 1, "fixtures": []}

Behaviour (mirrors ``scripts/fetch_fixtures.py``):

  * Existing files with the pinned hash are reused; no network is touched.
  * Downloads stream to ``<dest>.part``, are re-hashed from disk, and are
    atomically replaced into place only on a hash (and size) match.
  * A hash or size mismatch is an error and exits 1.
  * An empty lock is a no-op: prints ``nothing to do`` and exits 0.

Usage:
  python scripts/fetch_wild.py [--manifest PATH] [--dest PATH]
      [--timeout SECONDS]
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
DEFAULT_MANIFEST = ROOT / "corpus" / "matrix" / "wild.json"
DEFAULT_DEST = ROOT / "tools" / "wild"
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


def load_lock(path: Path) -> list[dict[str, Any]]:
    """Return the lock's fixture list; a missing lock reads as empty."""
    if not path.is_file():
        return []
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or not isinstance(data.get("fixtures"), list):
        raise ValueError(f"{path}: lock must be an object with a fixtures list")
    return data["fixtures"]


def _download_to_part(url: str, target: Path, timeout: float) -> None:
    """Stream ``url`` into ``target`` (a .part path)."""
    request = urllib.request.Request(url, headers={"User-Agent": "xtrax-wild/1"})
    with urllib.request.urlopen(request, timeout=timeout) as response, target.open("wb") as out:
        while True:
            chunk = response.read(CHUNK_SIZE)
            if not chunk:
                break
            out.write(chunk)
    # The caller re-hashes the finished file from disk before the atomic
    # replace, so a partial or truncated body can never be accepted.


def fetch_fixture(entry: dict[str, Any], dest_dir: Path, timeout: float) -> tuple[str, str]:
    """Fetch one lock entry; return (status, message)."""
    fid = str(entry.get("id") or "")
    expected = str(entry.get("sha256") or "").lower()
    url = entry.get("url")
    if not fid or len(expected) != 64 or not url:
        return fid or "<no-id>", f"error {fid}: entry needs id, url and a 64-char sha256"

    name = str(entry.get("dest") or (fid + ".jar"))
    if Path(name).name != name:
        return fid, f"error {fid}: dest must be a plain file name, got {name!r}"
    path = dest_dir / name
    expected_size = entry.get("size")

    if path.is_file():
        actual = sha256_file(path)
        if actual == expected:
            if expected_size is not None and path.stat().st_size != int(expected_size):
                return fid, f"error {fid}: size mismatch: expected {expected_size}"
            return fid, f"present {fid}: {path} sha256={actual[:12]}"
        # Wrong bytes on disk: fall through and re-download over the .part.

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
        return fid, f"error {fid}: download failed: {type(exc).__name__}: {exc}"

    actual = sha256_file(part)
    if actual != expected:
        try:
            part.unlink()
        except OSError:
            pass
        return fid, f"error {fid}: sha256 mismatch after download: expected {expected}"
    if expected_size is not None and part.stat().st_size != int(expected_size):
        actual_size = part.stat().st_size
        try:
            part.unlink()
        except OSError:
            pass
        return fid, (
            f"error {fid}: size mismatch after download: "
            f"expected {expected_size}, got {actual_size}"
        )
    os.replace(part, path)
    return fid, f"downloaded {fid}: {path} sha256={actual[:12]}"


def run(manifest_path: Path, dest_dir: Path, timeout: float = 120.0) -> int:
    try:
        entries = load_lock(manifest_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: cannot read lock {manifest_path}: {exc}")
        return 1
    if not entries:
        print("nothing to do: wild lock is empty")
        return 0
    failed = False
    for entry in entries:
        _fid, line = fetch_fixture(entry, dest_dir, timeout)
        print(line)
        if line.startswith("error"):
            failed = True
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--dest", type=Path, default=DEFAULT_DEST)
    parser.add_argument("--timeout", type=float, default=120.0)
    args = parser.parse_args(argv)
    return run(args.manifest.resolve(), args.dest.resolve(), timeout=args.timeout)


if __name__ == "__main__":
    sys.exit(main())
