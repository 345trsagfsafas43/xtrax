"""Hash-keyed stage cache.

A stage's output lives at work/cache/<aa>/<sha256>/<stage>/. The directory is
valid only while meta.json carries the key the stage computed from the input
jar, the tool identities and the stage parameters. Any mismatch wipes the
directory before the stage runs again.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from . import paths
from .util import read_json, sha256_json, write_json


@dataclass
class CacheSlot:
    stage: str
    directory: Path
    key: str
    hit: bool


class StageCache:
    def __init__(self, jar_sha256: str, enabled: bool = True) -> None:
        self.jar_sha256 = jar_sha256
        self.enabled = enabled
        self.base = paths.jar_cache_dir(jar_sha256)

    def key(self, stage: str, params: dict[str, Any], tool_ids: dict[str, str]) -> str:
        return sha256_json(
            {
                "jar": self.jar_sha256,
                "stage": stage,
                "params": params,
                "tools": tool_ids,
            }
        )

    def open(self, stage: str, key: str) -> CacheSlot:
        directory = self.base / stage
        if not self.enabled:
            return CacheSlot(stage=stage, directory=directory, key=key, hit=False)
        meta = read_json(directory / "meta.json", default=None)
        if isinstance(meta, dict) and meta.get("key") == key:
            return CacheSlot(stage=stage, directory=directory, key=key, hit=True)
        return CacheSlot(stage=stage, directory=directory, key=key, hit=False)

    def begin(self, slot: CacheSlot) -> Path:
        if slot.directory.exists():
            shutil.rmtree(slot.directory, ignore_errors=True)
        slot.directory.mkdir(parents=True, exist_ok=True)
        return slot.directory

    def commit(self, slot: CacheSlot, meta: Optional[dict[str, Any]] = None) -> None:
        if not self.enabled:
            return
        payload: dict[str, Any] = {
            "key": slot.key,
            "stage": slot.stage,
            "jar": self.jar_sha256,
        }
        if meta:
            payload.update(meta)
        write_json(slot.directory / "meta.json", payload)

    def artifact(self, stage: str, name: str = "result.json") -> Path:
        return self.base / stage / name
