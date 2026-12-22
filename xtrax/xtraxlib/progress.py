"""Append-only activity log for the live progress dashboard.

Every stage may drop a JSON line here; the dashboard tails it. Writes are
best-effort: a locked or read-only work directory must never fail a stage.
"""

from __future__ import annotations

import json
import threading
import time
from typing import Any

from . import paths

EVENTS_PATH = paths.WORK / "activity.jsonl"
TRIM_AFTER = 1500
_TRIM_TO = 600
_lock = threading.Lock()


def event(kind: str, message: str = "", **fields: Any) -> None:
    record: dict[str, Any] = {
        "ts": round(time.time(), 3),
        "kind": kind,
        "message": message,
    }
    record.update(fields)
    line = json.dumps(record, ensure_ascii=False, default=str) + "\n"
    try:
        EVENTS_PATH.parent.mkdir(parents=True, exist_ok=True)
        with _lock:
            with open(EVENTS_PATH, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(line)
            if EVENTS_PATH.stat().st_size > TRIM_AFTER * 220:
                lines = EVENTS_PATH.read_text(
                    encoding="utf-8", errors="replace"
                ).splitlines()
                if len(lines) > _TRIM_TO:
                    EVENTS_PATH.write_text(
                        "\n".join(lines[-_TRIM_TO:]) + "\n", encoding="utf-8"
                    )
    except OSError:
        pass


def read_events(limit: int = 120) -> list[dict[str, Any]]:
    try:
        lines = EVENTS_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    out: list[dict[str, Any]] = []
    for line in lines[-limit:]:
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            out.append(item)
    return out
