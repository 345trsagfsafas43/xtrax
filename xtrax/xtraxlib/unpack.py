"""Unpack / deobf stage: loader, packer and resource-layout detection.

Reads the jar as an archive and parses each class's constant pool. It answers
three questions that decide whether a plain decompile cascade can see the real
code:

* does the archive carry encrypted or non-class ``.class`` entries,
* does it embed nested archives or opaque high-entropy resources,
* do its classes define or load code at runtime (custom ClassLoader,
  ``defineClass`` references, native methods).

Optional extraction writes embedded archives and opaque resources under the
jar's work directory. Nothing is executed and nothing leaves the machine.
"""

from __future__ import annotations

import collections
import math
import time
import zipfile
from pathlib import Path
from typing import Any, Optional

from . import fingerprint, paths, zip as ziputil
from .classfile import ClassFormatError, parse_class
from .util import human_bytes, sha256_file

UNPACK_VERSION = "2"

CLASS_MAGIC = b"\xca\xfe\xba\xbe"
ZIP_MAGIC = b"PK\x03\x04"
MAX_INSIGHT_BYTES = 64 * 1024 * 1024
ENTROPY_SAMPLE_BYTES = 256 * 1024
MAX_EXTRACT_BYTES = 512 * 1024 * 1024
MAX_LIST = 40

# Suffixes that are normal resources in Minecraft client jars. Anything else
# (or an unknown suffix) is inspected by magic and entropy.
KNOWN_RESOURCE_SUFFIXES = {
    ".mf",
    ".properties",
    ".json",
    ".json5",
    ".txt",
    ".md",
    ".html",
    ".css",
    ".js",
    ".xml",
    ".yml",
    ".yaml",
    ".toml",
    ".ini",
    ".lang",
    ".csv",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".bmp",
    ".webp",
    ".tga",
    ".psd",
    ".ogg",
    ".wav",
    ".mp3",
    ".oga",
    ".flac",
    ".ttf",
    ".otf",
    ".fnt",
    ".fsh",
    ".vsh",
    ".glsl",
    ".vert",
    ".frag",
    ".nbt",
    ".mcmeta",
    ".mca",
    ".dat",
    ".bin",
    ".snbt",
    ".iceshader",
    ".material",
    ".materials",
    ".nshader",
    ".nsm",
    ".nvp",
    ".glb",
    ".gltf",
    ".obj",
    ".mtl",
    ".fbx",
    ".dds",
    ".license",
    ".nut",
    ".zip",
    ".jar",
}

SCRIPT_SUFFIXES = {".ps1", ".bat", ".cmd", ".sh", ".vbs", ".vbe", ".wsf", ".hta"}

# Constant-pool strings that point at runtime class definition or loading.
LOADER_UTF8_HINTS = {
    "defineClass": "defineClass",
    "defineAnonymousClass": "defineAnonymousClass",
    "loadClass": "loadClass",
    "findClass": "findClass",
    "getSystemClassLoader": "classloader-lookup",
    "URLClassLoader": "URLClassLoader",
    "ClassLoader": "ClassLoader",
    "Unsafe": "Unsafe",
    "Instrumentation": "Instrumentation",
    "MethodHandles": "MethodHandles",
    "Base64": "Base64",
    "Cipher": "Cipher",
}


def _entropy(sample: bytes) -> float:
    if not sample:
        return 0.0
    counts = collections.Counter(sample)
    total = len(sample)
    return round(-sum((n / total) * math.log2(n / total) for n in counts.values()), 3)


def _sample(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    limit = min(info.file_size, ENTROPY_SAMPLE_BYTES)
    if limit <= 0:
        return b""
    try:
        with zf.open(info, "r") as fh:
            data = fh.read(limit)
        return data
    except (OSError, zipfile.BadZipFile, RuntimeError):
        return b""


def _scuti_xor_key(data: bytes) -> Optional[int]:
    """Single-byte XOR key recovering a class magic, or None (wave two).

    Scuti (and derivatives: HsGuard, Eskid) pack payloads as blobs whose
    names and contents are XOR-encrypted with one byte. A blob that starts
    with ``CAFEBABE ^ key`` for exactly one key in 1..255 is a Scuti-shaped
    class blob; the same key must also make the name decode plausibly
    (printable ASCII). Multi-byte keys are out of scope — reported, not
    guessed.
    """
    if len(data) < 4:
        return None
    magic = b"\xca\xfe\xba\xbe"
    key = data[0] ^ magic[0]
    if key == 0:
        return None
    if bytes(b ^ key for b in data[:4]) != magic:
        return None
    return key


def _scuti_unpack_entry(name: str, data: bytes) -> Optional[dict[str, Any]]:
    """Try the Scuti blob decode for one non-class entry. Returns a record
    with the decoded class name + key when the shape matches, else None."""
    key = _scuti_xor_key(data)
    if key is None:
        return None
    decoded = bytes(b ^ key for b in name.encode("utf-8", "surrogatepass"))
    try:
        text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not all(32 <= ord(c) < 127 or c in "/._" for c in text):
        return None
    return {
        "entry": name,
        "xor_key": key,
        "decoded_name": text,
        "decoded_class": text[: -len(".class")] if text.endswith(".class") else text,
        "professional": "scuti-blob",
    }


def _is_safe_decoded_class_name(text: str) -> bool:
    """A decoded Scuti name is only trusted for repacking when it is a
    plain internal class path ending in ``.class`` with no traversal,
    drive, absolute, empty-segment, or control-character tricks."""
    if not text.endswith(".class") or "\\" in text or "\x00" in text:
        return False
    if text.startswith("/") or ":" in text:
        return False
    parts = text.split("/")
    return all(part and part not in (".", "..") for part in parts) and all(
        32 <= ord(c) < 127 for c in text
    )


def _repack_scuti(
    jar: Path,
    out_jar: Path,
    blobs: list[dict[str, Any]],
) -> dict[str, Any]:
    """Write a recovered jar: every non-blob entry byte-for-byte, every
    Scuti blob XOR-decoded to its decoded ``.class`` path.

    Fail-closed per blob: oversized entries, unsafe decoded names, decoded
    payloads without the class magic, and decoded-name collisions with an
    existing entry are skipped and counted — never guessed. The blob entry
    itself is dropped from the output (it is ciphertext, not a resource).
    """
    started = time.monotonic()
    jar = Path(jar).resolve()
    out_jar = Path(out_jar).resolve()
    report: dict[str, Any] = {
        "version": 1,
        "stage": "unpack-scuti-repack",
        "jar": str(jar),
        "out_jar": str(out_jar),
        "recovered": 0,
        "skipped_unsafe_name": 0,
        "skipped_collision": 0,
        "skipped_oversized": 0,
        "skipped_bad_payload": 0,
        "classes": [],
        "seconds": 0.0,
    }
    if jar == out_jar:
        report["error"] = "out_jar must differ from input jar"
        return report
    if not jar.is_file():
        report["error"] = f"jar not found: {jar}"
        return report

    blob_by_entry = {b["entry"]: b for b in blobs if isinstance(b, dict) and "entry" in b}
    with zipfile.ZipFile(jar) as zin:
        existing = {ziputil.normalize_entry_name(info.filename) for info in zin.infolist()}
        decoded_names = {str(b.get("decoded_name", "")) for b in blobs if isinstance(b, dict)}
        collisions = {
            name for name in decoded_names if name in existing and name not in blob_by_entry
        }
        if out_jar.parent:
            out_jar.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(out_jar, "w", zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                raw_name = info.filename
                name = ziputil.normalize_entry_name(raw_name)
                blob = blob_by_entry.get(name) or blob_by_entry.get(raw_name)
                if blob is None:
                    if info.is_dir():
                        zout.writestr(info, b"")
                    else:
                        try:
                            with zin.open(info, "r") as fh:
                                zout.writestr(info, fh.read(MAX_INSIGHT_BYTES + 1))
                        except Exception:
                            report["skipped_bad_payload"] += 1
                    continue
                # Blob entry: replaced by its decoded class (or dropped).
                decoded_name = str(blob.get("decoded_name", ""))
                if not _is_safe_decoded_class_name(decoded_name):
                    report["skipped_unsafe_name"] += 1
                    continue
                if decoded_name in collisions:
                    report["skipped_collision"] += 1
                    continue
                if info.file_size > MAX_INSIGHT_BYTES:
                    report["skipped_oversized"] += 1
                    continue
                try:
                    with zin.open(info, "r") as fh:
                        cipher = fh.read(MAX_INSIGHT_BYTES + 1)
                except Exception:
                    report["skipped_bad_payload"] += 1
                    continue
                if len(cipher) > MAX_INSIGHT_BYTES:
                    report["skipped_oversized"] += 1
                    continue
                key = int(blob.get("xor_key", 0) or 0)
                plain = bytes(b ^ key for b in cipher)
                if not plain.startswith(CLASS_MAGIC):
                    report["skipped_bad_payload"] += 1
                    continue
                zout.writestr(decoded_name, plain)
                report["recovered"] += 1
                report["classes"].append(decoded_name[: -len(".class")])
    report["seconds"] = round(time.monotonic() - started, 3)
    report["classes"].sort()
    return report


def _suffix(name: str) -> str:
    base = name.rsplit("/", 1)[-1]
    if "." not in base:
        return ""
    return "." + base.rsplit(".", 1)[-1].lower()


def _parse_manifest(zf: zipfile.ZipFile) -> dict[str, str]:
    info = None
    for candidate in zf.infolist():
        if ziputil.normalize_entry_name(candidate.filename) == "META-INF/MANIFEST.MF":
            info = candidate
            break
    if info is None or ziputil.is_zip_encrypted(info):
        return {}
    try:
        raw = zf.open(info, "r").read().decode("utf-8", "replace")
    except (KeyError, OSError, zipfile.BadZipFile, RuntimeError):
        return {}
    manifest: dict[str, str] = {}
    for line in raw.splitlines():
        if not line or line.startswith(" ") or ":" not in line:
            continue
        key, value = line.split(":", 1)
        manifest[key.strip()] = value.strip()
    return manifest


def _loader_insights(zf: zipfile.ZipFile, class_infos: list[zipfile.ZipInfo]) -> dict[str, Any]:
    classes: dict[str, Any] = {}
    parse_errors: list[dict[str, str]] = []
    for info in class_infos:
        try:
            # Audit XT-05: bounded read, never materialize an unbounded entry.
            with zf.open(info, "r") as fh:
                raw = fh.read(MAX_INSIGHT_BYTES + 1)
            if len(raw) > MAX_INSIGHT_BYTES:
                parse_errors.append({"entry": info.filename, "error": "entry exceeds insight cap"})
                continue
        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
            parse_errors.append({"entry": info.filename, "error": type(exc).__name__})
            continue
        if not raw.startswith(CLASS_MAGIC):
            continue
        try:
            parsed = parse_class(raw)
        except ClassFormatError as exc:
            parse_errors.append({"entry": info.filename, "error": str(exc)})
            continue
        classes[parsed.name] = parsed

    custom_loaders: list[str] = []
    loader_named: list[str] = []
    overrides: list[dict[str, Any]] = []
    define_refs: list[dict[str, Any]] = []
    native_classes: list[str] = []
    hint_classes: dict[str, int] = collections.Counter()

    for name, cls in classes.items():
        simple = cls.simple_name
        if "Loader" in simple or "ClassLoader" in simple:
            loader_named.append(name)
        cursor = cls.super_name
        hops = 0
        while cursor and hops < 32:
            if cursor == "java/lang/ClassLoader":
                custom_loaders.append(name)
                break
            parent = classes.get(cursor)
            if parent is None:
                break
            cursor = parent.super_name
            hops += 1
        method_names = {m[0] for m in cls.methods}
        override = sorted(method_names & {"loadClass", "findClass", "defineClass"})
        if override:
            overrides.append({"class": name, "methods": override})
        if any(m[2] & 0x0100 for m in cls.methods):
            native_classes.append(name)
        for token in cls.utf8:
            if token in LOADER_UTF8_HINTS and token not in (
                "ClassLoader",
                "Base64",
                "Cipher",
            ):
                define_refs.append({"class": name, "token": token})
                hint_classes[LOADER_UTF8_HINTS[token]] += 1
            elif token in LOADER_UTF8_HINTS:
                hint_classes[LOADER_UTF8_HINTS[token]] += 1

    return {
        "classes_parsed": len(classes),
        "parse_errors": parse_errors[:MAX_LIST],
        "custom_classloaders": custom_loaders[:MAX_LIST],
        "loader_named": loader_named[:MAX_LIST],
        "loader_overrides": overrides[:MAX_LIST],
        "define_class_refs": define_refs[:MAX_LIST],
        "native_classes": native_classes[:MAX_LIST],
        "hint_counts": dict(hint_classes.most_common()),
    }


def _extract_entries(
    jar: Path,
    targets: list[dict[str, Any]],
    dest: Path,
) -> list[dict[str, Any]]:
    """Copy selected entries out of the jar under a size budget."""
    dest.mkdir(parents=True, exist_ok=True)
    written: list[dict[str, Any]] = []
    budget = MAX_EXTRACT_BYTES
    with zipfile.ZipFile(jar) as zf:
        by_name: dict[str, zipfile.ZipInfo] = {}
        for candidate in zf.infolist():
            key = ziputil.normalize_entry_name(candidate.filename)
            by_name.setdefault(key, candidate)
        for idx, item in enumerate(targets):
            if item["size"] > budget:
                continue
            base = item["name"].rsplit("/", 1)[-1] or f"entry_{idx}.bin"
            safe = "".join(ch if ch.isalnum() or ch in "._-+" else "_" for ch in base)
            out = dest / f"{idx:03d}_{safe}"
            info = by_name.get(ziputil.normalize_entry_name(item["name"]))
            if info is None:
                written.append(
                    {"name": item["name"], "error": "entry disappeared before extraction"}
                )
                continue
            try:
                with zf.open(info, "r") as src, open(out, "wb") as dst:
                    total = 0
                    while True:
                        chunk = src.read(1 << 20)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > budget:
                            raise OverflowError("extraction budget exceeded")
                        dst.write(chunk)
            except (OSError, zipfile.BadZipFile, RuntimeError, OverflowError) as exc:
                try:
                    out.unlink(missing_ok=True)
                except OSError:
                    pass
                written.append({"name": item["name"], "error": f"{type(exc).__name__}: {exc}"})
                continue
            budget -= total
            digest = sha256_file(out)
            record = {
                "name": item["name"],
                "path": str(out),
                "size": total,
                "sha256": digest,
                "is_archive": _looks_like_zip(out),
            }
            if record["is_archive"]:
                record["nested_entries"] = _count_zip_entries(out)
            written.append(record)
    return written


def _looks_like_zip(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(4) == ZIP_MAGIC and zipfile.is_zipfile(path)
    except OSError:
        return False


def _count_zip_entries(path: Path) -> int:
    try:
        with zipfile.ZipFile(path) as zf:
            return len(zf.namelist())
    except (OSError, zipfile.BadZipFile):
        return 0


def analyze(
    jar: Path,
    *,
    scan: Optional[dict[str, Any]] = None,
    extract: bool = False,
    extract_dir: Optional[Path] = None,
    max_list: int = MAX_LIST,
    repack_scuti: bool = False,
    repack_out: Optional[Path] = None,
) -> dict[str, Any]:
    """Inspect ``jar`` and return a JSON-serialisable unpack report."""
    started = time.monotonic()
    jar = jar.resolve()
    if not jar.is_file():
        raise FileNotFoundError(f"jar not found: {jar}")
    sha = sha256_file(jar)
    size = jar.stat().st_size
    if scan is None or scan.get("sha256") != sha:
        scan = fingerprint.scan(jar)

    suffix_hist: dict[str, int] = collections.Counter()
    class_infos: list[zipfile.ZipInfo] = []
    encrypted_classes: list[dict[str, Any]] = []
    scuti_blobs: list[dict[str, Any]] = []
    embedded: list[dict[str, Any]] = []
    opaque: list[dict[str, Any]] = []
    scripts: list[dict[str, Any]] = []
    high_entropy: list[dict[str, Any]] = []
    mixin_configs: list[str] = []
    refmaps: list[str] = []
    total_entries = 0
    total_uncompressed = 0

    with zipfile.ZipFile(jar) as zf:
        manifest = _parse_manifest(zf)
        infos = [i for i in zf.infolist() if not i.is_dir()]
        class_plan = ziputil.plan_classes(zf.infolist(), zf=zf)
        total_entries = len(infos)
        for info in infos:
            name = ziputil.normalize_entry_name(info.filename)
            suffix = _suffix(name)
            suffix_hist[suffix or "(none)"] += 1
            total_uncompressed += info.file_size
            low = name.lower()
            if suffix == ".class":
                if id(info) not in class_plan.effective_ids:
                    continue
                class_infos.append(info)
                if info.file_size < 4:
                    encrypted_classes.append({"name": name, "size": info.file_size})
                    continue
                try:
                    with zf.open(info, "r") as fh:
                        head = fh.read(4)
                except (OSError, zipfile.BadZipFile, RuntimeError):
                    head = b""
                if head != CLASS_MAGIC:
                    encrypted_classes.append(
                        {
                            "name": name,
                            "size": info.file_size,
                            "magic": head.hex(),
                            "entropy": _entropy(_sample(zf, info)),
                        }
                    )
                continue
            if suffix in (".jar", ".zip", ".war", ".ear"):
                embedded.append({"name": name, "size": info.file_size, "suffix": suffix})
                continue
            base_low = low.rsplit("/", 1)[-1]
            if base_low.endswith(".mixins.json") or (
                base_low.startswith("mixins.") and base_low.endswith(".json")
            ):
                mixin_configs.append(name)
            if "refmap" in base_low and base_low.endswith(".json"):
                refmaps.append(name)
            if suffix in SCRIPT_SUFFIXES:
                scripts.append({"name": name, "size": info.file_size})
                continue

            sample = _sample(zf, info)
            # Wave two: Scuti blob packing. The payload is one payload
            # entry whose bytes XOR-decode (single byte) to a class file,
            # and whose name XOR-decodes to the original class path.
            blob = _scuti_unpack_entry(name, sample)
            if blob is not None:
                scuti_blobs.append(blob)
                continue
            if (
                sample.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"))
                and len(sample) >= 22
            ):
                # Embedded archive under a non-standard suffix.
                embedded.append(
                    {
                        "name": name,
                        "size": info.file_size,
                        "suffix": suffix,
                        "magic": "zip",
                    }
                )
                continue
            if suffix not in KNOWN_RESOURCE_SUFFIXES and suffix not in (".class", ""):
                opaque.append({"name": name, "size": info.file_size, "suffix": suffix})
            if len(sample) >= 256:
                ent = _entropy(sample)
                if ent >= 7.2 and suffix not in (
                    ".png",
                    ".ogg",
                    ".mp3",
                    ".ttf",
                    ".otf",
                    ".glb",
                    ".gltf",
                    ".dds",
                    ".zip",
                    ".jar",
                ):
                    high_entropy.append(
                        {
                            "name": name,
                            "size": info.file_size,
                            "entropy": ent,
                            "suffix": suffix or "(none)",
                        }
                    )

        insights = _loader_insights(zf, class_infos)

    mixin_fabric = bool(
        manifest.get("Fabric-Loom-Mixin-Remap-Type")
        or manifest.get("MixinConfigs")
        or mixin_configs
    )

    signals: list[dict[str, Any]] = []

    def signal(sid: str, weight: int, detail: Any) -> None:
        signals.append({"id": sid, "weight": weight, "detail": detail})

    if encrypted_classes:
        signal("encrypted-class-entries", 85, len(encrypted_classes))
    if scuti_blobs:
        signal("scuti-blob-packing", 80, [b["decoded_class"] for b in scuti_blobs[:8]])
    if embedded:
        signal("embedded-archives", 70, len(embedded))
    if insights["custom_classloaders"]:
        signal("custom-classloader", 75, insights["custom_classloaders"][:8])
    elif insights["loader_named"] or insights["loader_overrides"]:
        signal(
            "loader-named",
            55,
            (insights["loader_overrides"] or insights["loader_named"])[:8],
        )
    if insights["define_class_refs"]:
        tokens = sorted({r["token"] for r in insights["define_class_refs"]})
        signal("define-class-refs", 60, tokens)
    if insights["native_classes"]:
        signal("native-methods", 45, len(insights["native_classes"]))
    if opaque:
        signal("opaque-resources", 35, len(opaque))
    if high_entropy:
        signal("high-entropy-resources", 40, len(high_entropy))
    if scripts:
        signal("script-entries", 50, [s["name"] for s in scripts[:8]])
    if mixin_fabric:
        signal("fabric-mixin", 25, {"configs": len(mixin_configs), "refmaps": len(refmaps)})
    if encrypted_classes:
        signal("runtime-decryptor", 50, "class entries are ciphertext")

    signals.sort(key=lambda s: (-s["weight"], s["id"]))
    if encrypted_classes:
        loader, label, confidence = "encrypted-loader", "encrypted class entries", 0.88
    elif embedded and insights["define_class_refs"]:
        loader, label, confidence = (
            "nested-loader",
            "embedded archives loaded at runtime",
            0.82,
        )
    elif insights["custom_classloaders"] or (
        insights["define_class_refs"]
        and any(
            r["token"] in ("defineClass", "defineAnonymousClass")
            for r in insights["define_class_refs"]
        )
    ):
        loader, label, confidence = "custom-loader", "custom class loader", 0.8
    elif embedded:
        loader, label, confidence = "nested-archive", "embedded archives present", 0.68
    elif scripts:
        loader, label, confidence = (
            "script-bearing",
            "archive carries executable scripts",
            0.55,
        )
    elif insights["native_classes"]:
        loader, label, confidence = "native-code", "native methods present", 0.5
    elif mixin_fabric:
        loader, label, confidence = "fabric-mixin", "Fabric mixin remap jar", 0.42
    else:
        loader, label, confidence = "plain", "no loader or packer signature", 0.2

    verdict_fp = (scan.get("verdict") or {}).get("family") if isinstance(scan, dict) else None
    tags: list[dict[str, Any]] = [
        {
            "id": "unpack:" + loader,
            "label": label,
            "detail": {"confidence": confidence, "signals": [s["id"] for s in signals]},
            "severity": "high" if loader in ("encrypted-loader", "nested-loader") else "info",
        }
    ]
    if mixin_fabric:
        tags.append(
            {
                "id": "unpack:mixin",
                "label": "mixin remap metadata",
                "detail": {"configs": mixin_configs[:8], "refmaps": refmaps[:8]},
                "severity": "info",
            }
        )
    if scripts:
        tags.append(
            {
                "id": "unpack:scripts",
                "label": "executable scripts inside archive",
                "detail": scripts[:8],
                "severity": "high",
            }
        )

    extracted: list[dict[str, Any]] = []
    if extract:
        dest = extract_dir or (paths.jar_work_dir(sha) / "unpack" / "extracted")
        targets = [
            *embedded,
            *opaque,
            *scripts,
            *[{"name": e["name"], "size": e["size"]} for e in high_entropy],
        ]
        # De-duplicate by entry name while keeping order.
        seen: set[str] = set()
        unique = []
        for t in targets:
            if t["name"] in seen:
                continue
            seen.add(t["name"])
            unique.append(t)
        extracted = _extract_entries(jar, unique, dest)

    scuti_repack: Optional[dict[str, Any]] = None
    if repack_scuti:
        dest_jar = (
            Path(repack_out).resolve()
            if repack_out is not None
            else paths.jar_work_dir(sha) / f"{jar.stem}-scuti-recovered.jar"
        )
        scuti_repack = _repack_scuti(jar, dest_jar, scuti_blobs)

    report: dict[str, Any] = {
        "stage": "unpack",
        "unpack_version": UNPACK_VERSION,
        "jar": str(jar),
        "sha256": sha,
        "size": size,
        "size_human": human_bytes(size),
        "seconds": round(time.monotonic() - started, 3),
        "archive": {
            "entries": total_entries,
            "uncompressed_bytes": total_uncompressed,
            "classes": len(class_infos),
            "multi_release_selected": class_plan.multi_release_selected,
            "multi_release_skipped": class_plan.multi_release_skipped,
            "runtime_major": ziputil.runtime_major(),
            "duplicate_entries": class_plan.duplicates,
            "unsafe_entries": class_plan.unsafe,
            "module_info_entries": class_plan.module_info_entries,
            "suffix_histogram": dict(suffix_hist.most_common(20)),
            "manifest": manifest,
            "encrypted_class_entry_count": len(encrypted_classes),
            "encrypted_class_entries": encrypted_classes[:max_list],
            "embedded_archive_count": len(embedded),
            "embedded_archives": embedded[:max_list],
            "scuti_blob_count": len(scuti_blobs),
            "scuti_blobs": scuti_blobs[:max_list],
        },
        "loaders": insights,
        "suspicious": {
            "opaque_resource_count": len(opaque),
            "opaque_resources": opaque[:max_list],
            "high_entropy_count": len(high_entropy),
            "high_entropy_resources": high_entropy[:max_list],
            "script_entries": scripts[:max_list],
        },
        "mixin": {
            "fabric": mixin_fabric,
            "configs": mixin_configs[:max_list],
            "refmaps": refmaps[:max_list],
        },
        "fingerprint_family": verdict_fp,
        "signals": signals,
        "verdict": {
            "loader": loader,
            "label": label,
            "confidence": confidence,
            "signals": [s["id"] for s in signals],
        },
        "tags": tags,
        "extracted": extracted,
        "scuti_repack": scuti_repack,
    }
    return report
