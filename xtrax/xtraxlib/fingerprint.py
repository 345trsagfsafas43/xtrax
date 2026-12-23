"""Stage 1: fingerprint.

Reads the jar's zip directory and every class file's constant pool, then
answers four questions: what is in the archive, how were names shaped, what
protection is present, and which obfuscator family the tokens point at.

No class is executed and no network is touched.
"""

from __future__ import annotations

import collections
import time
import zipfile
from pathlib import Path
from typing import Any, Optional

from . import classfile, paths, transforms as transforms_stage, zip as ziputil
from .classfile import ClassFormatError, parse_class
from .util import human_bytes, read_json, sha256_file, top_counts

MARKER_MAGIC = b"\xca\xfe\xba\xbe"

ARCHIVE_SUFFIXES = (".jar", ".zip", ".war", ".ear")

MAX_GLOBAL_TOKENS = 400_000
# Audit XT-05: per-class decompression cap. A class file is never legitimately
# this large; reads past it are streamed-and-truncated, never fully buffered.
MAX_CLASS_BYTES = 64 * 1024 * 1024


def load_rules() -> dict[str, Any]:
    rules = read_json(paths.RULES_DIR / "fingerprint.json", default=None)
    if not isinstance(rules, dict) or not isinstance(rules.get("rules"), list):
        return {"version": 0, "rules": []}
    return rules


def _name_shape(names: list[str]) -> dict[str, Any]:
    single = 0
    short = 0
    numeric = 0
    for full in names:
        simple = full.rsplit("/", 1)[-1]
        base = simple.split("$", 1)[0]
        if len(base) == 1:
            single += 1
        if len(base) <= 2 and base.isalnum():
            short += 1
        if any(segment.isdigit() and segment for segment in full.split("/")[:-1]):
            numeric += 1
    total = len(names) or 1
    return {
        "single_char": single,
        "short_alnum": short,
        "numeric_package": numeric,
        "single_char_ratio": round(single / total, 3),
        "short_alnum_ratio": round(short / total, 3),
    }


def _classloader_chain(
    classes: dict[str, classfile.ClassInfo],
) -> tuple[list[str], list[str]]:
    loaders: list[str] = []
    named: list[str] = []
    for name, info in classes.items():
        if "Loader" in info.simple_name or "ClassLoader" in info.simple_name:
            named.append(name)
        cursor = info.super_name
        hops = 0
        while cursor and hops < 32:
            if cursor == "java/lang/ClassLoader":
                loaders.append(name)
                break
            parent = classes.get(cursor)
            if parent is None:
                break
            cursor = parent.super_name
            hops += 1
    return loaders, named


def _structure(classes: dict[str, classfile.ClassInfo]) -> dict[str, Any]:
    """Bytecode-shape metrics that survive string-table and manifest stripping."""
    total = len(classes) or 1
    methods = [method for c in classes.values() for method in c.methods]
    method_total = len(methods) or 1
    cls_syn = sum(1 for c in classes.values() if c.access & 0x1000)
    m_syn = sum(1 for m in methods if m[2] & 0x1000)
    clinit = sum(1 for c in classes.values() if any(m[0] == "<clinit>" for m in c.methods))
    srcfile = sum(1 for c in classes.values() if c.source_file)
    throwable = sum(1 for c in classes.values() if c.super_name == "java/lang/Throwable")
    longs = [s for c in classes.values() for s in c.strings if len(s) >= 6]
    cipher = [
        s for s in longs if sum(1 for ch in s if ord(ch) > 126 or ord(ch) < 32) / len(s) > 0.25
    ]
    long_total = len(longs) or 1
    random_cls = sum(
        1
        for c in classes.values()
        if not c.source_file
        and len(c.simple_name.split("$", 1)[0]) >= 10
        and c.simple_name.split("$", 1)[0].isalpha()
        and c.simple_name.split("$", 1)[0].islower()
    )
    return {
        "classes": len(classes),
        "methods": len(methods),
        "synthetic_classes": cls_syn,
        "synthetic_methods": m_syn,
        "class_synthetic_ratio": round(cls_syn / total, 4),
        "method_synthetic_ratio": round(m_syn / method_total, 4),
        "source_file_ratio": round(srcfile / total, 4),
        "clinit_ratio": round(clinit / total, 4),
        "throwable_super_ratio": round(throwable / total, 4),
        "long_strings": len(longs),
        "encrypted_strings": len(cipher),
        "encrypted_string_ratio": round(len(cipher) / long_total, 4),
        "random_class_count": random_cls,
    }


def _match_evidence(
    evidence: dict[str, str],
    string_blob: str,
    string_set: set[str],
    name_blob: str,
    names: list[str],
    attr_blob: str,
    attr_set: set[str],
    manifest_blob: str,
    structure: dict[str, Any],
) -> Optional[dict[str, Any]]:
    kind = evidence.get("kind", "")
    pattern = evidence.get("pattern", "")
    if not pattern:
        return None
    if kind == "string_contains":
        if pattern in string_blob:
            return {
                "kind": kind,
                "pattern": pattern,
                "hits": min(string_blob.count(pattern), 9999),
            }
    elif kind == "string_equals":
        if pattern in string_set:
            return {"kind": kind, "pattern": pattern, "hits": 1}
    elif kind == "class_prefix":
        hits = sum(1 for n in names if n.startswith(pattern))
        if hits:
            return {"kind": kind, "pattern": pattern, "hits": hits}
    elif kind == "class_contains":
        if pattern in name_blob:
            return {
                "kind": kind,
                "pattern": pattern,
                "hits": min(name_blob.count(pattern), 9999),
            }
    elif kind == "attr_equals":
        if pattern in attr_set:
            return {"kind": kind, "pattern": pattern, "hits": 1}
    elif kind == "attr_contains":
        if pattern in attr_blob:
            return {
                "kind": kind,
                "pattern": pattern,
                "hits": min(attr_blob.count(pattern), 9999),
            }
    elif kind == "manifest_value_contains":
        if pattern in manifest_blob:
            return {"kind": kind, "pattern": pattern, "hits": 1}
    elif kind in ("structure_at_least", "structure_at_most"):
        metric, _, raw = pattern.partition(":")
        try:
            threshold = float(raw)
            value = float(structure.get(metric))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return None
        matched = value >= threshold if kind == "structure_at_least" else value <= threshold
        if matched:
            return {
                "kind": kind,
                "pattern": pattern,
                "metric": metric,
                "value": round(value, 4),
                "hits": 1,
            }
    return None


def scan(jar: Path) -> dict[str, Any]:
    started = time.monotonic()
    jar = jar.resolve()
    if not jar.is_file():
        raise FileNotFoundError(f"jar not found: {jar}")

    sha = sha256_file(jar)
    size = jar.stat().st_size
    rules = load_rules()

    entries: list[zipfile.ZipInfo] = []
    encrypted: list[dict[str, Any]] = []
    nested: list[dict[str, Any]] = []
    parse_errors: list[dict[str, str]] = []
    classes: dict[str, classfile.ClassInfo] = {}

    version_hist: collections.Counter[int] = collections.Counter()
    package_hist: collections.Counter[str] = collections.Counter()
    super_hist: collections.Counter[str] = collections.Counter()
    attr_hist: collections.Counter[str] = collections.Counter()
    source_files: set[str] = set()
    string_set: set[str] = set()
    string_parts: list[str] = []
    name_parts: list[str] = []
    attr_parts: list[str] = []
    native_classes: list[str] = []
    resource_count = 0

    with zipfile.ZipFile(jar) as zf:
        entries = zf.infolist()
        class_plan = ziputil.plan_classes(entries, zf=zf)
        for info in entries:
            name = ziputil.normalize_entry_name(info.filename)
            if info.is_dir():
                continue
            lowered = name.lower()
            if lowered.endswith(ARCHIVE_SUFFIXES) and not name.startswith("META-INF/"):
                nested.append({"entry": name, "bytes": info.file_size})
                continue
            if not lowered.endswith(".class"):
                resource_count += 1
                continue
            if id(info) not in class_plan.effective_ids:
                continue
            if ziputil.is_zip_encrypted(info):
                encrypted.append(
                    {
                        "entry": name,
                        "bytes": info.file_size,
                        "head": "",
                        "encrypted": True,
                    }
                )
                continue
            try:
                with zf.open(info, "r") as fh:
                    data = fh.read(MAX_CLASS_BYTES + 1)
                if len(data) > MAX_CLASS_BYTES:
                    parse_errors.append(
                        {"entry": name, "error": f"class entry exceeds {MAX_CLASS_BYTES} bytes"}
                    )
                    continue
            except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
                parse_errors.append({"entry": name, "error": f"read error: {exc}"})
                continue
            if len(data) < 4 or data[:4] != MARKER_MAGIC:
                encrypted.append(
                    {
                        "entry": name,
                        "bytes": info.file_size,
                        "head": data[:8].hex(),
                    }
                )
                continue
            try:
                parsed = parse_class(data)
            except (ClassFormatError, Exception) as exc:  # noqa: BLE001 - parser is strict on purpose
                parse_errors.append({"entry": name, "error": str(exc)})
                continue
            classes[parsed.name] = parsed
            version_hist[parsed.major] += 1
            package_hist[parsed.package] += 1
            super_hist[parsed.super_name or "<none>"] += 1
            for attr in parsed.attrs:
                attr_hist[attr] += 1
                attr_parts.append(attr)
            if parsed.source_file:
                source_files.add(parsed.source_file)
            if parsed.native_methods:
                native_classes.append(parsed.name)
            for value in parsed.strings:
                if value not in string_set and len(string_set) < MAX_GLOBAL_TOKENS:
                    string_set.add(value)
                    string_parts.append(value)
            for value in parsed.utf8:
                if value not in string_set and len(string_set) < MAX_GLOBAL_TOKENS:
                    string_set.add(value)
                    string_parts.append(value)
            name_parts.append(parsed.name)

    names = list(classes.keys())
    name_blob = "\n".join(name_parts)
    string_blob = "\n".join(string_parts)
    attr_blob = "\n".join(attr_parts)
    manifest = classfile.read_manifest(jar)
    manifest_blob = "\n".join(f"{k}: {v}" for k, v in manifest.items())
    transform_inventory = transforms_stage.analyze(
        jar,
        encrypted_entries=len(encrypted),
    )

    signals: list[dict[str, Any]] = []
    structure = _structure(classes)
    for rule in rules.get("rules", []):
        hits: list[dict[str, Any]] = []
        evidence_list = rule.get("evidence", [])
        for evidence in evidence_list:
            match = _match_evidence(
                evidence,
                string_blob,
                string_set,
                name_blob,
                names,
                attr_blob,
                set(attr_hist),
                manifest_blob,
                structure,
            )
            if match:
                hits.append(match)
        if rule.get("mode") == "all" and len(hits) < len(evidence_list):
            hits = []
        if hits:
            weight = int(rule.get("weight", 50))
            confidence = round(min(0.99, weight / 100.0), 2)
            if rule.get("mode") == "all" and evidence_list:
                coverage = len(hits) / len(evidence_list)
                confidence = round(min(0.99, confidence * (0.55 + 0.45 * coverage)), 2)
            signals.append(
                {
                    "id": rule.get("id", "unknown"),
                    "label": rule.get("label", rule.get("id", "unknown")),
                    "weight": weight,
                    "confidence": confidence,
                    "mode": rule.get("mode", "any"),
                    "source": rule.get("source", ""),
                    "evidence": hits,
                }
            )
    signals.sort(key=lambda s: (-s["weight"], s["id"]))

    loaders, loader_named = _classloader_chain(classes)
    shape = _name_shape(names)
    total_classes = len(names)

    tags: list[dict[str, Any]] = []

    def tag(tag_id: str, label: str, detail: Any, severity: str = "info") -> None:
        tags.append({"id": tag_id, "label": label, "detail": detail, "severity": severity})

    if encrypted:
        tag(
            "encrypted-class-entries",
            "class entries are not class files",
            len(encrypted),
            "high",
        )
    if nested:
        tag("nested-archive", "archive carries nested archives", len(nested), "high")
    if loaders:
        tag(
            "custom-classloader",
            "classes extend java.lang.ClassLoader",
            loaders[:10],
            "high",
        )
    elif loader_named:
        tag("loader-named", "classes named for loading", loader_named[:10], "medium")
    if native_classes:
        tag(
            "native-methods",
            "classes declare native methods",
            len(native_classes),
            "medium",
        )
    if shape["numeric_package"]:
        tag(
            "numeric-rename",
            "package segments are numeric",
            shape["numeric_package"],
            "medium",
        )
    if total_classes and shape["short_alnum_ratio"] >= 0.7:
        tag(
            "short-name-rename",
            "most class names are one or two characters",
            shape["short_alnum_ratio"],
            "medium",
        )
    root_classes = package_hist.get("", 0)
    if total_classes and root_classes / total_classes >= 0.5:
        tag(
            "root-package-dump",
            "most classes sit in the default package",
            root_classes,
            "medium",
        )
    if total_classes >= 100 and len(source_files) <= 2:
        tag(
            "debug-stripped",
            "source file names removed or flattened",
            sorted(source_files)[:4],
            "low",
        )
    strong = [s for s in signals if s["weight"] >= 80]
    if len(strong) >= 2:
        tag(
            "stacked-obfuscation",
            "more than one strong marker present",
            [s["id"] for s in strong],
            "high",
        )
    recovery = [
        e
        for e in (i.filename for i in entries)
        if "recovery" in e.lower() or "cracked" in e.lower()
    ]
    if recovery:
        tag(
            "prior-patch-artifacts",
            "archive already carries patched or recovery entries",
            recovery[:8],
            "info",
        )

    if structure["class_synthetic_ratio"] >= 0.8 and structure["method_synthetic_ratio"] >= 0.6:
        tag(
            "synthetic-classes",
            "most classes and methods carry ACC_SYNTHETIC",
            {
                "class_ratio": structure["class_synthetic_ratio"],
                "method_ratio": structure["method_synthetic_ratio"],
            },
            "medium",
        )
    if signals:
        primary = signals[0]
        confidence = primary.get("confidence")
        if confidence is None:
            confidence = round(min(0.99, primary["weight"] / 100.0), 2)
        family = primary["id"]
        family_label = primary["label"]
    elif encrypted:
        family, family_label, confidence = (
            "encrypted-loader",
            "encrypted class entries",
            0.55,
        )
    elif loaders:
        family, family_label, confidence = "custom-loader", "custom class loader", 0.45
    elif transform_inventory["verdict"]["family"] == "generic-obfuscated":
        family = "generic-obfuscated"
        family_label = "generic obfuscation transforms"
        confidence = transform_inventory["verdict"]["confidence"]
    elif total_classes and shape["short_alnum_ratio"] >= 0.7:
        family, family_label, confidence = (
            "renamed",
            "name-obfuscated, family unknown",
            0.35,
        )
    else:
        family, family_label, confidence = "unmarked", "no marker found", 0.2

    majors = {str(k): v for k, v in sorted(version_hist.items())}
    latest_major = max(version_hist) if version_hist else None

    result: dict[str, Any] = {
        "stage": "fingerprint",
        "jar": str(jar),
        "sha256": sha,
        "size": size,
        "size_human": human_bytes(size),
        "seconds": round(time.monotonic() - started, 3),
        "structure": structure,
        "archive": {
            "entries": len(entries),
            "classes": total_classes,
            "resources": resource_count,
            "multi_release_classes": sum(
                1
                for i in entries
                if not i.is_dir()
                and ziputil.normalize_entry_name(i.filename).endswith(".class")
                and ziputil.multi_release_parts(i.filename) is not None
            ),
            "multi_release_selected": class_plan.multi_release_selected,
            "multi_release_skipped": class_plan.multi_release_skipped,
            "runtime_major": ziputil.runtime_major(),
            "duplicate_entries": class_plan.duplicates,
            "unsafe_entries": class_plan.unsafe,
            "module_info_entries": class_plan.module_info_entries,
            "nested_archives": nested,
            "encrypted_entries": encrypted[:50],
            "encrypted_entry_count": len(encrypted),
            "manifest": manifest,
        },
        "class_version": {
            "histogram": majors,
            "newest_major": latest_major,
            "newest_jdk": _major_to_jdk(latest_major),
        },
        "names": {
            "shape": shape,
            "top_packages": top_counts(dict(package_hist), 15),
            "package_count": len(package_hist),
        },
        "hierarchy": {
            "top_superclasses": top_counts(dict(super_hist), 10),
            "classloaders": loaders[:20],
            "classloader_named": loader_named[:20],
            "native_classes": native_classes[:20],
        },
        "attributes": top_counts(dict(attr_hist), 12),
        "transforms": transform_inventory,
        "signals": signals,
        "tags": tags,
        "verdict": {
            "family": family,
            "label": family_label,
            "confidence": confidence,
            "markers": [s["id"] for s in signals],
        },
        "errors": parse_errors[:50],
        "error_count": len(parse_errors),
    }
    return result


def _major_to_jdk(major: Optional[int]) -> Optional[str]:
    if not major:
        return None
    table = {
        45: "1.1",
        46: "1.2",
        47: "1.3",
        48: "1.4",
        49: "5",
        50: "6",
        51: "7",
        52: "8",
        53: "9",
        54: "10",
        55: "11",
        56: "12",
        57: "13",
        58: "14",
        59: "15",
        60: "16",
        61: "17",
        62: "18",
        63: "19",
        64: "20",
        65: "21",
        66: "22",
        67: "23",
        68: "24",
        69: "25",
    }
    return table.get(major, f"major {major}")
