"""Unpack / loader-detection stage tests."""

from __future__ import annotations

import io
import struct
import zipfile
from pathlib import Path

from xtraxlib import paths, unpack


def _class_bytes(
    name: str, super_name: str = "java/lang/Object", extra: tuple[str, ...] = ()
) -> bytes:
    """Minimal valid class file: constant pool, this/super, no members."""
    cp = bytearray()
    count = 1

    def utf8(text: str) -> int:
        nonlocal count
        raw = text.encode("utf-8")
        cp.extend(struct.pack(">BH", 1, len(raw)) + raw)
        count += 1
        return count - 1

    def clazz(name_index: int) -> int:
        nonlocal count
        cp.extend(struct.pack(">BH", 7, name_index))
        count += 1
        return count - 1

    name_idx = utf8(name)
    this_idx = clazz(name_idx)
    super_idx = clazz(utf8(super_name))
    for text in extra:
        utf8(text)
    out = bytearray(b"\xca\xfe\xba\xbe")
    out += struct.pack(">HH", 0, 52)
    out += struct.pack(">H", count) + cp
    out += struct.pack(">HHH", 0x0021, this_idx, super_idx)
    out += struct.pack(">HHHH", 0, 0, 0, 0)
    return bytes(out)


def _write_jar(path: Path, entries: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


def test_plain_sample_has_no_loader(tmp_path: Path) -> None:
    jar = paths.ROOT / "corpus" / "plain" / "sample.jar"
    report = unpack.analyze(jar)
    assert report["stage"] == "unpack"
    assert report["verdict"]["loader"] == "plain"
    assert report["archive"]["classes"] == 7
    assert report["archive"]["encrypted_class_entry_count"] == 0


def test_skidfuscator_sample_still_plain_loader(tmp_path: Path) -> None:
    jar = paths.ROOT / "corpus" / "skidfuscator" / "sample-skid.jar"
    report = unpack.analyze(jar)
    assert report["verdict"]["loader"] == "plain"
    assert report["archive"]["classes"] >= 7


def test_encrypted_class_entries_detected(tmp_path: Path) -> None:
    jar = _write_jar(
        tmp_path / "enc.jar",
        {
            "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\nMain-Class: a.Main\n",
            "a/Main.class": b"\xca\xfe\xba\xbe" + b"\x00" * 64,
            "a/Secret.class": bytes(range(256)) * 4,
        },
    )
    report = unpack.analyze(jar)
    assert report["verdict"]["loader"] == "encrypted-loader"
    assert report["archive"]["encrypted_class_entry_count"] == 1
    assert report["archive"]["encrypted_class_entries"][0]["name"] == "a/Secret.class"


def test_embedded_archive_detected_and_extracted(tmp_path: Path) -> None:
    nested = io.BytesIO()
    with zipfile.ZipFile(nested, "w") as zf:
        zf.writestr("inner/A.class", b"\xca\xfe\xba\xbe")
        zf.writestr("inner/B.class", b"\xca\xfe\xba\xbe")
    jar = _write_jar(
        tmp_path / "nest.jar",
        {
            "a/Main.class": _class_bytes("a/Main"),
            "assets/blob.dat": nested.getvalue(),
        },
    )
    out = tmp_path / "extracted"
    report = unpack.analyze(jar, extract=True, extract_dir=out)
    assert report["archive"]["embedded_archive_count"] == 1
    assert report["verdict"]["loader"] == "nested-archive"
    assert report["extracted"]
    rec = report["extracted"][0]
    assert rec["is_archive"] is True
    assert rec["nested_entries"] == 2
    assert Path(rec["path"]).is_file()


def test_custom_classloader_detected(tmp_path: Path) -> None:
    loader_cls = _class_bytes("pkg/SecretLoader", "java/lang/ClassLoader", extra=("defineClass",))
    jar = _write_jar(
        tmp_path / "loader.jar",
        {"pkg/SecretLoader.class": loader_cls},
    )
    report = unpack.analyze(jar)
    assert "pkg/SecretLoader" in report["loaders"]["custom_classloaders"]
    assert any(r["token"] == "defineClass" for r in report["loaders"]["define_class_refs"])
    assert report["verdict"]["loader"] == "custom-loader"
    assert report["verdict"]["confidence"] >= 0.75


def test_script_entries_flagged(tmp_path: Path) -> None:
    jar = _write_jar(
        tmp_path / "script.jar",
        {
            "a/Main.class": _class_bytes("a/Main"),
            "media/session.ps1": b"Write-Host 'hello'\n",
        },
    )
    report = unpack.analyze(jar)
    assert report["suspicious"]["script_entries"][0]["name"] == "media/session.ps1"
    assert report["verdict"]["loader"] == "script-bearing"
    assert any(t["id"] == "unpack:scripts" for t in report["tags"])


def test_high_entropy_resource_flagged(tmp_path: Path) -> None:
    # Deterministic pseudo-random bytes with high entropy.
    blob = bytes((i * 73 + 41) % 256 for i in range(4096))
    jar = _write_jar(
        tmp_path / "blob.jar",
        {
            "a/Main.class": _class_bytes("a/Main"),
            "payload.bin": blob,
        },
    )
    report = unpack.analyze(jar)
    assert report["suspicious"]["high_entropy_count"] == 1
    assert report["suspicious"]["high_entropy_resources"][0]["entropy"] >= 7.2


def test_scuti_blob_detected(tmp_path: Path) -> None:
    """Wave two: Scuti packs classes as single-byte-XOR blobs (name and
    content). The blob must decode to a plausible class path."""
    raw = _class_bytes("a/Main")
    key = 0x5A
    enc_name = "".join(chr(ord(c) ^ key) for c in "a/Main.class")
    jar = _write_jar(
        tmp_path / "scuti.jar",
        {
            enc_name: bytes(b ^ key for b in raw),
            "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\r\n\r\n",
        },
    )
    report = unpack.analyze(jar)
    blobs = report["archive"]["scuti_blobs"]
    assert len(blobs) == 1, report["archive"]
    assert blobs[0]["xor_key"] == key
    assert blobs[0]["decoded_class"] == "a/Main"
    assert "scuti-blob-packing" in [s["id"] for s in report["signals"]]


def test_scuti_repack_recovers_class_bytes(tmp_path: Path) -> None:
    """Wave three: --repack-scuti writes a recovered jar whose decoded
    class is byte-identical to the original; the ciphertext blob entry
    is dropped, ordinary entries pass through untouched."""
    raw = _class_bytes("a/Main")
    key = 0x5A
    enc_name = "".join(chr(ord(c) ^ key) for c in "a/Main.class")
    jar = _write_jar(
        tmp_path / "scuti.jar",
        {
            enc_name: bytes(b ^ key for b in raw),
            "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\r\n\r\n",
        },
    )
    out_jar = tmp_path / "recovered.jar"
    report = unpack.analyze(jar, repack_scuti=True, repack_out=out_jar)
    repack = report["scuti_repack"]
    assert repack is not None
    assert repack["recovered"] == 1, repack
    assert repack["classes"] == ["a/Main"]
    assert out_jar.is_file()
    with zipfile.ZipFile(out_jar) as zf:
        assert zf.read("a/Main.class") == raw
        assert enc_name not in zf.namelist()
        assert "META-INF/MANIFEST.MF" in zf.namelist()


def test_scuti_repack_refuses_collision(tmp_path: Path) -> None:
    """A decoded class path that already exists as a plain entry is
    skipped and counted, never overwritten."""
    raw = _class_bytes("a/Main")
    other = _class_bytes("a/Other")
    key = 0x5A
    enc_name = "".join(chr(ord(c) ^ key) for c in "a/Main.class")
    jar = _write_jar(
        tmp_path / "scuti-collide.jar",
        {
            enc_name: bytes(b ^ key for b in raw),
            "a/Main.class": other,
            "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\r\n\r\n",
        },
    )
    out_jar = tmp_path / "recovered2.jar"
    report = unpack.analyze(jar, repack_scuti=True, repack_out=out_jar)
    repack = report["scuti_repack"]
    assert repack is not None
    assert repack["recovered"] == 0, repack
    assert repack["skipped_collision"] == 1
    with zipfile.ZipFile(out_jar) as zf:
        assert zf.read("a/Main.class") == other


def test_cli_unpack_json(tmp_path: Path) -> None:
    from xtraxlib.cli import main

    out = tmp_path / "unpack.json"
    rc = main(
        [
            "--out",
            str(out),
            "unpack",
            str(paths.ROOT / "corpus" / "plain" / "sample.jar"),
            "--no-cache",
        ]
    )
    assert rc == 0
    assert out.is_file()
