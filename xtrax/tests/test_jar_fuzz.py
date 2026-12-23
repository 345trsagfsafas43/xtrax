"""No-crash contract over mutated jars: every stage answers with JSON, no traceback.

A deterministic seeded mutator builds structurally valid (and one deliberately
invalid) jars from the committed corpus sample, then the CLI is run on the
full offline pipeline: scan, unpack, patch with an empty rule set, and
decompile behind a tiny pre-flight limit so no engine launches. Every command
must emit exactly one parseable JSON object on stdout and exit 0 or 1; exit 1
must carry an ``error`` field, and neither stream may contain a traceback.
"""

from __future__ import annotations

import io
import json
import os
import random
import struct
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

XTRAX = Path(__file__).resolve().parent.parent
ENTRY = XTRAX / "xtrax.py"
ROOT = XTRAX.parent
PLAIN_JAR = ROOT / "corpus" / "plain" / "sample.jar"
SEED = 0x5EED


def _valid_class_bytes() -> bytes:
    with zipfile.ZipFile(PLAIN_JAR) as zf:
        names = sorted(n for n in zf.namelist() if n.endswith(".class"))
        return zf.read(names[0])


def _write_zip(
    path: Path, entries: list[tuple[str, bytes]], compression: int = zipfile.ZIP_DEFLATED
) -> Path:
    import warnings

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(path, "w", compression=compression) as zf:
            for name, data in entries:
                info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
                info.compress_type = compression
                zf.writestr(info, data)
    return path


def _patch_major(class_bytes: bytes, major: int) -> bytes:
    data = bytearray(class_bytes)
    data[6:8] = struct.pack(">H", major)
    return bytes(data)


def _corrupt_crc_jar(path: Path, class_bytes: bytes) -> Path:
    _write_zip(path, [("bad/Crc.class", class_bytes)], compression=zipfile.ZIP_STORED)
    raw = bytearray(path.read_bytes())
    local = raw.find(b"PK\x03\x04")
    central = raw.find(b"PK\x01\x02")
    assert local >= 0 and central >= 0
    for offset in (local + 14, central + 16):
        raw[offset] ^= 0xFF
    path.write_bytes(bytes(raw))
    return path


def _zip_bomb_inner(size: int = 4 * 1024 * 1024) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("payload.bin", date_time=(2020, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        zf.writestr(info, b"\x00" * size)
    return buf.getvalue()


def build_mutants(directory: Path) -> dict[str, Path]:
    rng = random.Random(SEED)
    cls = _valid_class_bytes()
    directory.mkdir(parents=True, exist_ok=True)
    mutants: dict[str, Path] = {}

    # 1. Truncated class entry (valid zip, half a class body).
    cut = max(1, len(cls) // 2 + rng.randrange(0, 8))
    mutants["truncated-class"] = _write_zip(
        directory / "truncated-class.jar", [("bad/Truncated.class", cls[:cut])]
    )

    # 2. Bad CRC in both local and central headers (zip opens, read fails).
    mutants["bad-crc"] = _corrupt_crc_jar(directory / "bad-crc.jar", cls)

    # 3. Zero-byte and magic-only class entries.
    mutants["zero-byte-class"] = _write_zip(
        directory / "zero-byte-class.jar",
        [
            ("empty/Zero.class", b""),
            ("bad/Magic.class", b"\xca\xfe\xba\xbe"),
            ("ok/Fine.class", cls),
        ],
    )

    # 4. Weird and hostile entry names, duplicates, module-info, MR versions.
    mutants["weird-names"] = _write_zip(
        directory / "weird-names.jar",
        [
            ("../escape.class", cls),
            ("/absolute/Path.class", cls),
            ("a\\b\\Backslash.class", cls),
            ("sp ace/na\u00e9me.class", cls),
            ("dup/Dup.class", cls),
            ("dup/Dup.class", _patch_major(cls, 52)),
            ("module-info.class", cls),
            ("META-INF/versions/17/Multi.class", cls),
            ("META-INF/versions/99/TooNew.class", cls),
            ("zero/Zero.class", b""),
        ],
    )

    # 5. Mixed class majors, including beyond every engine capability cap.
    majors = [45, 52, 61, 62, 65, 66, 99]
    mutants["mixed-majors"] = _write_zip(
        directory / "mixed-majors.jar",
        [(f"majors/M{major}.class", _patch_major(cls, major)) for major in majors],
    )

    # 6. Nested zip bomb (resource, never expanded by scan/unpack; guard trips).
    mutants["nested-zip-bomb"] = _write_zip(
        directory / "nested-zip-bomb.jar",
        [
            ("nested/bomb.zip", _zip_bomb_inner()),
            ("ok/Fine.class", cls),
        ],
    )

    # 7. Many entries with high compression ratio (uncompressed-bytes guard).
    mutants["uncompressed-bomb"] = _write_zip(
        directory / "uncompressed-bomb.jar",
        [(f"resources/blob-{i}.bin", b"\x00" * 200_000) for i in range(20)]
        + [("ok/Fine.class", cls)],
    )

    # 8. Random byte-flipped class bodies with a deterministic seed.
    flipped = bytearray(cls)
    for _ in range(12):
        pos = rng.randrange(10, len(flipped))
        flipped[pos] ^= 1 << rng.randrange(0, 8)
    mutants["bit-flipped-class"] = _write_zip(
        directory / "bit-flipped-class.jar",
        [("mut/Flipped.class", bytes(flipped)), ("ok/Fine.class", cls)],
    )

    # 9. Deliberately invalid archive: must be a JSON error with exit 1, never
    # a traceback.
    bad = directory / "not-a-zip.jar"
    bad.write_bytes(b"this is not a zip archive\n" * 4)
    mutants["not-a-zip"] = bad

    return mutants


@pytest.fixture(scope="module")
def mutants(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    return build_mutants(tmp_path_factory.mktemp("jar-fuzz"))


@pytest.fixture(scope="module")
def empty_rules(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("rules") / "empty.json"
    path.write_text(json.dumps({"version": 1, "rules": []}), encoding="utf-8")
    return path


def _run(
    args: list[str], env_extra: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-X", "utf8", str(ENTRY), *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=90,
        env=env,
    )


def _assert_json_contract(proc: subprocess.CompletedProcess[str], stage: str) -> dict[str, Any]:
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr
    assert proc.returncode in (0, 1), proc.stderr
    payload = json.loads(proc.stdout)
    assert isinstance(payload, dict)
    assert payload.get("stage") == stage
    if proc.returncode == 1:
        assert "error" in payload
        assert isinstance(payload["error"], str) and payload["error"]
    return payload


def _scan_unpack_patch(
    jar: Path, empty_rules: Path, tmp_path: Path
) -> list[tuple[str, dict[str, Any], int]]:
    results: list[tuple[str, dict[str, Any], int]] = []
    for expected_stage, args in (
        ("fingerprint", ["scan", str(jar), "--no-cache"]),
        ("unpack", ["unpack", str(jar), "--no-cache"]),
        (
            "patch",
            [
                "patch",
                str(jar),
                "--rules",
                str(empty_rules),
                "--output",
                str(tmp_path / "patched.jar"),
                "--no-cache",
            ],
        ),
    ):
        proc = _run(args)
        results.append(
            (expected_stage, _assert_json_contract(proc, expected_stage), proc.returncode)
        )
    return results


@pytest.mark.parametrize(
    "mutant",
    [
        "truncated-class",
        "bad-crc",
        "zero-byte-class",
        "weird-names",
        "mixed-majors",
        "nested-zip-bomb",
        "uncompressed-bomb",
        "bit-flipped-class",
    ],
)
def test_full_pipeline_never_crashes_on_mutated_jar(
    mutants: dict[str, Path],
    empty_rules: Path,
    mutant: str,
    tmp_path: Path,
) -> None:
    jar = mutants[mutant]
    results = _scan_unpack_patch(jar, empty_rules, tmp_path)
    for stage, payload, rc in results:
        assert payload["stage"] == stage
        if rc == 1:
            assert "error" in payload
    patch_payload, patch_rc = results[2][1], results[2][2]
    if patch_rc == 0:
        assert patch_payload["status"] == "empty"
        assert patch_payload["ok"] is False
    else:
        assert patch_payload["error"]

    # Decompile is behind the size guard (1 byte) so no engine can launch on
    # arbitrary mutated jars; the guard still has to emit full stage JSON.
    proc = _run(
        ["decompile", str(jar), "--no-cache", "--no-scan"],
        env_extra={"XTRAX_MAX_JAR_BYTES": "1"},
    )
    payload = _assert_json_contract(proc, "decompile")
    assert proc.returncode == 0
    assert payload["limited"] is True
    assert payload["ok"] is False
    assert payload["engines"] == []
    assert payload["tripped"][0]["limit"] == "max_jar_bytes"


def test_not_a_zip_returns_json_error_and_exit_1(
    mutants: dict[str, Path], empty_rules: Path, tmp_path: Path
) -> None:
    jar = mutants["not-a-zip"]
    for expected_stage, args in (
        ("fingerprint", ["scan", str(jar), "--no-cache"]),
        ("unpack", ["unpack", str(jar), "--no-cache"]),
        (
            "patch",
            [
                "patch",
                str(jar),
                "--rules",
                str(empty_rules),
                "--output",
                str(tmp_path / "out.jar"),
                "--no-cache",
            ],
        ),
    ):
        proc = _run(args)
        assert proc.returncode == 1
        _assert_json_contract(proc, expected_stage)


def test_nested_zip_bomb_uncompressed_guard_trips(
    mutants: dict[str, Path],
) -> None:
    jar = mutants["uncompressed-bomb"]
    proc = _run(
        ["decompile", str(jar), "--no-cache", "--no-scan"],
        env_extra={"XTRAX_MAX_UNCOMPRESSED_BYTES": "100000"},
    )
    payload = _assert_json_contract(proc, "decompile")
    assert proc.returncode == 0
    assert payload["limited"] is True
    assert any(item["limit"] == "max_uncompressed_bytes" for item in payload["tripped"])
    assert payload["engines"] == []


def test_mutants_are_deterministic(tmp_path: Path) -> None:
    first = build_mutants(tmp_path / "one")
    second = build_mutants(tmp_path / "two")
    assert set(first) == set(second)
    for name in first:
        assert first[name].read_bytes() == second[name].read_bytes()
