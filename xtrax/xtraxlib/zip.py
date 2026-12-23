"""Shared jar/zip edge-case handling for scan, unpack and class iteration.

Covers the cases a plain ``zipfile`` loop gets wrong:

* names written with backslashes by Windows tools,
* duplicate normalized entry names (first occurrence wins; later ones are
  reported),
* unsafe paths (absolute, drive-letter or ``..`` segments) — never extracted
  by name, only reported,
* multi-release class entries under ``META-INF/versions/<N>/...``: the highest
  version whose Java release is ``<=`` the runtime class-file major wins, with
  the unversioned entry as the fallback,
* ``module-info.class`` recognition,
* zip-level encrypted members (general-purpose bit 0) — the entry is not read
  through ``zipfile`` because it raises, the caller classifies it instead.

Zip64 archives are read transparently by ``zipfile``; nothing here reimplements
the container format.
"""

from __future__ import annotations

import os
import zipfile
from dataclasses import dataclass, field
from typing import Optional

MR_PREFIX = "META-INF/versions/"
DEFAULT_RUNTIME_MAJOR = 65  # Java 21 class-file major, the toolchain default
MIN_CLASS_MAJOR = 45

RawInfo = tuple[zipfile.ZipInfo, str]


def normalize_entry_name(name: str) -> str:
    """Normalize a zip entry name to forward slashes."""
    return name.replace("\\", "/")


def runtime_major(default: int = DEFAULT_RUNTIME_MAJOR) -> int:
    """Runtime class-file major from ``XTRAX_RUNTIME_MAJOR`` or the default."""
    raw = os.environ.get("XTRAX_RUNTIME_MAJOR", "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value >= MIN_CLASS_MAJOR else default


def is_unsafe_name(name: str) -> bool:
    """True when an entry name could escape an extraction directory."""
    norm = normalize_entry_name(name)
    if norm.startswith("/"):
        return True
    if len(norm) >= 2 and norm[1] == ":":
        return True
    parts = norm.split("/")
    return any(part == ".." for part in parts)


def multi_release_parts(name: str) -> Optional[tuple[int, str]]:
    """Return ``(version, inner_path)`` for a valid multi-release name."""
    norm = normalize_entry_name(name)
    if not norm.startswith(MR_PREFIX):
        return None
    rest = norm[len(MR_PREFIX) :]
    version, sep, inner = rest.partition("/")
    if not sep or not inner or not version.isdigit():
        return None
    value = int(version)
    if value <= 0:
        return None
    if "/" in inner and is_unsafe_name(inner):
        return None
    return value, inner


def is_module_info(name: str) -> bool:
    """True for ``module-info.class`` at any (multi-release) location."""
    norm = normalize_entry_name(name)
    parts = multi_release_parts(norm)
    inner = parts[1] if parts else norm
    return inner.rsplit("/", 1)[-1] == "module-info.class"


def is_zip_encrypted(info: zipfile.ZipInfo) -> bool:
    """General-purpose bit 0 marks a traditional zip-encrypted member."""
    return bool(info.flag_bits & 0x1)


@dataclass
class ClassPlan:
    """Effective class entries after name normalization and MR selection."""

    effective: list[RawInfo] = field(default_factory=list)
    effective_ids: set[int] = field(default_factory=set)
    duplicates: list[str] = field(default_factory=list)
    unsafe: list[str] = field(default_factory=list)
    multi_release_entries: list[str] = field(default_factory=list)
    multi_release_selected: list[dict[str, object]] = field(default_factory=list)
    multi_release_skipped: list[dict[str, object]] = field(default_factory=list)
    module_info_entries: list[str] = field(default_factory=list)
    base_names: dict[int, str] = field(default_factory=dict)


def plan_classes(
    infos: list[zipfile.ZipInfo], runtime_class_major: Optional[int] = None
) -> ClassPlan:
    """Resolve duplicate names and multi-release class precedence.

    Only non-directory ``.class`` entries participate in selection; every
    non-directory entry participates in duplicate and unsafe-name detection.
    """
    runtime = runtime_major() if runtime_class_major is None else runtime_class_major
    runtime_release = runtime - 44
    plan = ClassPlan()

    seen_names: set[str] = set()
    duplicate_seen: set[str] = set()
    for info in infos:
        if info.is_dir():
            continue
        norm = normalize_entry_name(info.filename)
        if norm in seen_names and norm not in duplicate_seen:
            duplicate_seen.add(norm)
            plan.duplicates.append(norm)
        seen_names.add(norm)
        if is_unsafe_name(info.filename) and norm not in plan.unsafe:
            plan.unsafe.append(norm)

    # Group class entries by their effective base path.
    groups: dict[str, list[tuple[zipfile.ZipInfo, str, Optional[int]]]] = {}
    order: list[tuple[zipfile.ZipInfo, str]] = []
    for info in infos:
        if info.is_dir():
            continue
        norm = normalize_entry_name(info.filename)
        if not norm.endswith(".class") or norm.endswith("/"):
            continue
        parts = multi_release_parts(norm)
        base = norm
        version: Optional[int] = None
        if parts is not None:
            version, base = parts
            plan.multi_release_entries.append(norm)
        groups.setdefault(base, []).append((info, norm, version))
        order.append((info, base))

    chosen_ids: set[int] = set()
    chosen_info: dict[int, tuple[int, str, Optional[int]]] = {}
    for base, members in groups.items():
        base_entry: Optional[tuple[int, str, Optional[int]]] = None
        eligible: list[tuple[int, int, str]] = []
        for index, (_info, norm, version) in enumerate(members):
            if version is None:
                if base_entry is None:
                    base_entry = (index, norm, None)
                continue
            if version <= runtime_release:
                eligible.append((version, index, norm))
            else:
                plan.multi_release_skipped.append(
                    {
                        "entry": norm,
                        "base": base,
                        "version": version,
                        "runtime_major": runtime,
                    }
                )
        winner: Optional[tuple[int, str, Optional[int]]] = base_entry
        if eligible:
            top_version, top_index, top_norm = max(eligible, key=lambda item: (item[0], -item[1]))
            if base_entry is None or top_version > 0:
                winner = (top_index, top_norm, top_version)
        if winner is None:
            continue
        win_index, win_norm, win_version = winner
        win_info = members[win_index][0]
        chosen_ids.add(id(win_info))
        chosen_info[id(win_info)] = (win_index, win_norm, win_version)
        plan.base_names[id(win_info)] = base
        if win_version is not None:
            plan.multi_release_selected.append(
                {
                    "entry": win_norm,
                    "base": base,
                    "version": win_version,
                    "runtime_major": runtime,
                }
            )

    for info, base in order:
        if id(info) in chosen_ids:
            plan.effective.append((info, base))
            plan.effective_ids.add(id(info))
            if is_module_info(info.filename):
                norm = normalize_entry_name(info.filename)
                if norm not in plan.module_info_entries:
                    plan.module_info_entries.append(norm)
    return plan


def entry_normalized(info: zipfile.ZipInfo) -> str:
    return normalize_entry_name(info.filename)
