"""Zip/jar edge cases: zip64, duplicates, backslashes, MR precedence, encryption."""

from __future__ import annotations

import struct
import warnings
import zipfile
from pathlib import Path

import pytest

from xtraxlib import classfile, fingerprint, unpack, zip as ziputil


def class_bytes(name: str = "pkg/Sample", major: int = 52, flags: int = 0x0021) -> bytes:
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

    this_idx = clazz(utf8(name))
    super_idx = clazz(utf8("java/lang/Object"))
    out = bytearray(b"\xca\xfe\xba\xbe")
    out += struct.pack(">HH", 0, major)
    out += struct.pack(">H", count) + cp
    out += struct.pack(">HHH", flags, this_idx, super_idx)
    out += struct.pack(">HHHH", 0, 0, 0, 0)
    return bytes(out)


def write_jar(path: Path, entries: list[tuple[str, bytes]]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return path


def mark_zip_encrypted(path: Path) -> None:
    raw = bytearray(path.read_bytes())
    assert raw[:4] == b"PK\x03\x04"
    raw[6:8] = struct.pack("<H", 0x0001)
    cd = raw.index(b"PK\x01\x02")
    raw[cd + 8 : cd + 10] = struct.pack("<H", 0x0001)
    path.write_bytes(bytes(raw))


def test_zip64_entry_is_read_by_scan_and_unpack(tmp_path: Path) -> None:
    jar = tmp_path / "zip64.jar"
    with zipfile.ZipFile(jar, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        with zf.open("pkg/Big.class", "w", force_zip64=True) as fh:
            fh.write(class_bytes("pkg/Big", 61))
    scan = fingerprint.scan(jar)
    assert scan["archive"]["classes"] == 1
    assert scan["class_version"]["newest_major"] == 61
    report = unpack.analyze(jar)
    assert report["archive"]["classes"] == 1
    assert report["archive"]["encrypted_class_entry_count"] == 0


def test_empty_jar_scan_and_unpack(tmp_path: Path) -> None:
    jar = tmp_path / "empty.jar"
    with zipfile.ZipFile(jar, "w"):
        pass
    scan = fingerprint.scan(jar)
    assert scan["archive"]["entries"] == 0
    assert scan["archive"]["classes"] == 0
    assert scan["archive"]["resources"] == 0
    report = unpack.analyze(jar)
    assert report["archive"]["entries"] == 0
    assert report["archive"]["classes"] == 0


def test_resources_only_jar_scan_and_unpack(tmp_path: Path) -> None:
    jar = write_jar(tmp_path / "res.jar", [("assets/a.txt", b"hello"), ("x.json", b"{}")])
    scan = fingerprint.scan(jar)
    assert scan["archive"]["classes"] == 0
    assert scan["archive"]["resources"] == 2
    report = unpack.analyze(jar)
    assert report["archive"]["classes"] == 0
    assert report["archive"]["entries"] == 2


def test_duplicate_entries_first_wins_and_reported(tmp_path: Path) -> None:
    jar = tmp_path / "dup.jar"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        write_jar(
            jar,
            [
                ("pkg/Dup.class", class_bytes("pkg/Dup", 52)),
                ("pkg/Dup.class", class_bytes("pkg/Dup", 61)),
            ],
        )
    scan = fingerprint.scan(jar)
    assert scan["archive"]["classes"] == 1
    assert scan["class_version"]["newest_major"] == 52
    assert scan["archive"]["duplicate_entries"] == ["pkg/Dup.class"]
    report = unpack.analyze(jar)
    assert report["archive"]["classes"] == 1
    assert report["archive"]["duplicate_entries"] == ["pkg/Dup.class"]
    assert report["archive"]["encrypted_class_entry_count"] == 0


def test_backslash_entry_names_are_normalized(tmp_path: Path) -> None:
    jar = tmp_path / "backslash.jar"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        write_jar(
            jar,
            [
                ("pkg\\Util.class", class_bytes("pkg/Util", 52)),
                ("data\\config.properties", b"a=1\n"),
            ],
        )
    scan = fingerprint.scan(jar)
    assert scan["archive"]["classes"] == 1
    assert scan["archive"]["resources"] == 1
    assert scan["names"]["top_packages"] == [{"name": "pkg", "count": 1}]
    report = unpack.analyze(jar)
    assert report["archive"]["classes"] == 1
    assert report["archive"]["suffix_histogram"].get(".properties") == 1


def test_unsafe_entry_names_are_flagged_not_extracted(tmp_path: Path) -> None:
    jar = write_jar(
        tmp_path / "unsafe.jar",
        [
            ("../escape.txt", b"x"),
            ("/absolute.txt", b"y"),
            ("C:/drive.txt", b"z"),
            ("ok/file.txt", b"ok"),
        ],
    )
    scan = fingerprint.scan(jar)
    assert sorted(scan["archive"]["unsafe_entries"]) == [
        "../escape.txt",
        "/absolute.txt",
        "C:/drive.txt",
    ]
    dest = tmp_path / "extract"
    report = unpack.analyze(jar, extract=True, extract_dir=dest)
    written = {Path(item["path"]).name for item in report["extracted"]}
    assert all(".." not in name for name in written)
    assert not (tmp_path / "escape.txt").exists()


def test_module_info_entry_is_recognised(tmp_path: Path) -> None:
    jar = write_jar(
        tmp_path / "module.jar",
        [
            ("module-info.class", class_bytes("module-info", 61, flags=0x8000)),
            ("pkg/Mod.class", class_bytes("pkg/Mod", 61)),
        ],
    )
    scan = fingerprint.scan(jar)
    assert scan["archive"]["classes"] == 2
    assert scan["archive"]["module_info_entries"] == ["module-info.class"]
    report = unpack.analyze(jar)
    assert report["archive"]["classes"] == 2
    assert report["archive"]["module_info_entries"] == ["module-info.class"]


def test_multi_release_precedence_respects_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    jar = write_jar(
        tmp_path / "mr.jar",
        [
            ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nMulti-Release: true\r\n\r\n"),
            ("mr/Main.class", class_bytes("mr/Main", 52)),
            ("META-INF/versions/9/mr/Main.class", class_bytes("mr/Main", 53)),
            ("META-INF/versions/17/mr/Main.class", class_bytes("mr/Main", 61)),
            ("META-INF/versions/25/mr/Main.class", class_bytes("mr/Main", 69)),
        ],
    )
    monkeypatch.setenv("XTRAX_RUNTIME_MAJOR", "65")  # Java 21
    scan = fingerprint.scan(jar)
    assert scan["archive"]["classes"] == 1
    assert scan["archive"]["multi_release_classes"] == 3
    assert scan["class_version"]["newest_major"] == 61
    selected = scan["archive"]["multi_release_selected"]
    assert [item["version"] for item in selected] == [17]
    skipped = scan["archive"]["multi_release_skipped"]
    assert [item["version"] for item in skipped] == [25]
    report = unpack.analyze(jar)
    assert report["archive"]["classes"] == 1
    assert [item["version"] for item in report["archive"]["multi_release_selected"]] == [17]

    monkeypatch.setenv("XTRAX_RUNTIME_MAJOR", "53")  # Java 9
    scan9 = fingerprint.scan(jar)
    assert scan9["class_version"]["newest_major"] == 53
    assert [item["version"] for item in scan9["archive"]["multi_release_selected"]] == [9]
    assert sorted(item["version"] for item in scan9["archive"]["multi_release_skipped"]) == [17, 25]

    monkeypatch.setenv("XTRAX_RUNTIME_MAJOR", "52")  # Java 8: base only
    scan8 = fingerprint.scan(jar)
    assert scan8["class_version"]["newest_major"] == 52
    assert scan8["archive"]["multi_release_selected"] == []
    assert len(scan8["archive"]["multi_release_skipped"]) == 3


def test_multi_release_only_above_runtime_has_no_classes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    jar = write_jar(
        tmp_path / "mr-high.jar",
        [
            ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nMulti-Release: true\r\n\r\n"),
            ("META-INF/versions/21/Main.class", class_bytes("Main", 65)),
        ],
    )
    monkeypatch.setenv("XTRAX_RUNTIME_MAJOR", "61")
    scan = fingerprint.scan(jar)
    assert scan["archive"]["classes"] == 0
    assert scan["class_version"]["newest_major"] is None
    assert [item["version"] for item in scan["archive"]["multi_release_skipped"]] == [21]


def test_iter_classes_uses_effective_multi_release(tmp_path: Path) -> None:
    jar = write_jar(
        tmp_path / "mr.jar",
        [
            ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nMulti-Release: true\r\n\r\n"),
            ("pkg/Main.class", class_bytes("pkg/Main", 52)),
            ("META-INF/versions/9/pkg/Main.class", class_bytes("pkg/Main", 53)),
        ],
    )
    default = list(classfile.iter_classes(jar))
    assert len(default) == 1
    assert (
        "9" in default[0][0] or "version" in default[0][0] or default[0][0].endswith("Main.class")
    )
    assert default[0][1] is not None and default[0][1].major == 53
    everything = list(classfile.iter_classes(jar, include_multi_release=True))
    assert len(everything) == 2
    entries = classfile.list_entries(jar)
    assert [entry.is_multi_release for entry in entries] == [False, False, True]


def test_zip_encrypted_member_is_classified_not_crash(tmp_path: Path) -> None:
    jar = write_jar(tmp_path / "enc.jar", [("pkg/Secret.class", class_bytes("pkg/Secret", 52))])
    mark_zip_encrypted(jar)
    scan = fingerprint.scan(jar)
    assert scan["archive"]["classes"] == 0
    assert scan["archive"]["encrypted_entry_count"] == 1
    assert scan["archive"]["encrypted_entries"][0]["entry"] == "pkg/Secret.class"
    assert scan["archive"]["encrypted_entries"][0]["encrypted"] is True
    report = unpack.analyze(jar)
    assert report["archive"]["encrypted_class_entry_count"] == 1
    assert report["archive"]["classes"] == 1
    default = list(classfile.iter_classes(jar))
    assert len(default) == 1
    assert default[0][1] is None and "encrypted" in (default[0][2] or "")


def test_plan_classes_helper_directly() -> None:
    infos = [
        zipfile.ZipInfo("a\\B.class"),
        zipfile.ZipInfo("META-INF/versions/17/a/B.class"),
        zipfile.ZipInfo("META-INF/versions/9/a/B.class"),
    ]
    plan = ziputil.plan_classes(infos, runtime_class_major=65, multi_release=True)
    assert len(plan.effective) == 1
    assert plan.effective[0][1] == "a/B.class"
    assert plan.multi_release_selected[0]["version"] == 17
    # Audit XT-04: without the manifest flag versioned entries never win.
    bare = ziputil.plan_classes(infos, runtime_class_major=65)
    assert bare.multi_release_selected == []
    assert len(bare.multi_release_skipped) == 2
    assert ziputil.multi_release_parts("META-INF/versions/9/x/Y.class") == (9, "x/Y.class")
    assert ziputil.multi_release_parts("META-INF/versions/x/Y.class") is None
    assert ziputil.is_module_info("META-INF/versions/17/module-info.class")
    assert ziputil.runtime_major() >= 52
