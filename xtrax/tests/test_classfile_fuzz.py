"""Adversarial tests for the untrusted-bytes class parser.

parse_class() must either return a ClassInfo or raise ClassFormatError.
No other exception (IndexError, struct.error, KeyError, RecursionError,
OverflowError, UnicodeDecodeError, MemoryError) may escape.
"""

from __future__ import annotations

import random
import struct
import zipfile
from pathlib import Path

import pytest

from xtraxlib import paths
from xtraxlib.classfile import ClassFormatError, parse_class

MAGIC = 0xCAFEBABE
SAMPLE_JAR = paths.ROOT / "corpus" / "plain" / "sample.jar"


def _header(major: int = 52, minor: int = 0) -> bytes:
    return struct.pack(">IHH", MAGIC, minor, major)


def _cp(count: int, *entries: bytes) -> bytes:
    return struct.pack(">H", count) + b"".join(entries)


def _utf8(raw: bytes) -> bytes:
    return b"\x01" + struct.pack(">H", len(raw)) + raw


def _assemble(
    pool: bytes,
    *,
    major: int = 52,
    minor: int = 0,
    access: int = 0x21,
    this_class: int = 2,
    super_class: int = 0,
    interfaces: tuple[int, ...] = (),
    fields_raw: bytes = b"\x00\x00",
    methods_raw: bytes = b"\x00\x00",
    attrs_raw: bytes = b"\x00\x00",
) -> bytes:
    body = struct.pack(">HHH", access, this_class, super_class)
    body += struct.pack(">H", len(interfaces))
    body += b"".join(struct.pack(">H", index) for index in interfaces)
    body += fields_raw + methods_raw + attrs_raw
    return _header(major, minor) + pool + body


def _minimal_pool() -> bytes:
    # #1 Utf8 "A", #2 Class #1
    return _cp(3, _utf8(b"A"), b"\x07\x00\x01")


def _minimal_class(major: int = 52, minor: int = 0) -> bytes:
    return _assemble(_minimal_pool(), major=major, minor=minor)


def _first_sample_class() -> bytes:
    with zipfile.ZipFile(SAMPLE_JAR) as zf:
        name = next(n for n in zf.namelist() if n.endswith(".class"))
        return zf.read(name)


def _only_format_errors(data: bytes) -> None:
    try:
        parse_class(data)
    except ClassFormatError:
        return
    except Exception as exc:  # noqa: BLE001 - the point is to catch every leak
        raise AssertionError(
            f"{type(exc).__name__} escaped parse_class: {exc} "
            f"(input prefix {data[:40].hex()})"
        ) from exc


def test_empty_and_short_headers_raise_format_error() -> None:
    for data in (b"", b"\xca", b"\xca\xfe", b"\xca\xfe\xba"):
        with pytest.raises(ClassFormatError):
            parse_class(data)


def test_wrong_magic_raises_format_error() -> None:
    tail = _minimal_class()[4:]
    for magic in (0x00000000, 0xDEADBEEF, 0xCAFEBABF):
        with pytest.raises(ClassFormatError):
            parse_class(struct.pack(">I", magic) + tail)
    with pytest.raises(ClassFormatError):
        parse_class(b"\xde\xad\xbe\xef" + tail)


@pytest.mark.parametrize("major", [0, 44, 69, 65535])
def test_major_version_boundaries_are_recorded(major: int) -> None:
    info = parse_class(_minimal_class(major=major))
    assert info.major == major
    assert info.name == "A"


def test_minor_version_boundary_is_recorded() -> None:
    info = parse_class(_minimal_class(minor=65535))
    assert info.minor == 65535


def test_truncated_real_class_at_every_byte_offset() -> None:
    raw = _first_sample_class()
    assert len(raw) > 100
    assert parse_class(raw).name == "sample/Hash"
    for cut in range(len(raw)):
        with pytest.raises(ClassFormatError):
            parse_class(raw[:cut])


@pytest.mark.parametrize("tag", [0, 2, 13, 14, 21, 255])
def test_unknown_constant_pool_tags_raise_format_error(tag: int) -> None:
    data = _header() + _cp(2, bytes([tag]) + b"\x00\x01") + b"\x00" * 14
    with pytest.raises(ClassFormatError):
        parse_class(data)


def test_cp_tag_19_is_module_and_truncation_is_rejected() -> None:
    # Tag 19 is CP_MODULE in classfile.py, so it is a valid tag, not a bad one.
    truncated = _header(53) + _cp(2, bytes([19]) + b"\x00")
    with pytest.raises(ClassFormatError):
        parse_class(truncated)
    # A well-formed module entry with a Class this_class still parses.
    pool = _cp(
        4,
        _utf8(b"A"),
        b"\x13\x00\x01",  # CP_MODULE -> #1
        b"\x07\x00\x01",  # CP_CLASS -> #1
    )
    info = parse_class(_assemble(pool, major=53, this_class=3))
    assert info.name == "A"


@pytest.mark.parametrize(
    "entry",
    [
        b"\x01\xff\xff\x00",  # Utf8 length 65535, one byte of payload
        b"\x01\x00\x05AB",  # Utf8 length 5, two bytes remaining
        b"\x03\x00\x01\x02",  # Integer, 3 of 4 bytes
        b"\x04\x00\x01\x02\x03",  # Float, 3 of 4 bytes
        b"\x05\x00\x01\x02\x03\x04\x05\x06\x07",  # Long, 7 of 8 bytes
        b"\x06",  # Double, no payload
        b"\x07\x00",  # Class, one byte of index
        b"\x08\x01",  # String, one byte of index
        b"\x09\x00\x01\x00",  # Fieldref, 3 of 4 bytes
        b"\x0c\x00\x01",  # NameAndType, 2 of 4 bytes
        b"\x0f\x01\x00",  # MethodHandle, 2 of 3 bytes
        b"\x10\x00",  # MethodType, one byte of index
        b"\x11\x00\x01\x00",  # Dynamic, 3 of 4 bytes
        b"\x12\x00\x01",  # InvokeDynamic, 2 of 4 bytes
        b"\x14\x00",  # Package, one byte of index
    ],
)
def test_truncated_constant_pool_entry_raises_format_error(entry: bytes) -> None:
    data = _header() + _cp(2, entry)
    with pytest.raises(ClassFormatError):
        parse_class(data)


def test_oversized_constant_pool_count_with_few_bytes() -> None:
    data = _header() + struct.pack(">H", 0xFFFF) + _utf8(b"A")
    with pytest.raises(ClassFormatError):
        parse_class(data)
    # Only the count itself present.
    with pytest.raises(ClassFormatError):
        parse_class(_header() + struct.pack(">H", 0xFFFF))


@pytest.mark.parametrize("count", [0, 1])
def test_zero_and_one_length_constant_pool(count: int) -> None:
    # Truncated right after the count.
    with pytest.raises(ClassFormatError):
        parse_class(_header() + struct.pack(">H", count))
    # Full body but this_class has no valid Class entry to point at.
    body = struct.pack(">HHHHHHH", 0x21, 1 if count else 0, 0, 0, 0, 0, 0)
    with pytest.raises(ClassFormatError):
        parse_class(_header() + struct.pack(">H", count) + body)


def test_class_entry_with_nonexistent_utf8_raises_format_error() -> None:
    # #1 Utf8 "A", #2 Class -> #99 (out of range)
    pool = _cp(3, _utf8(b"A"), b"\x07\x00\x63")
    with pytest.raises(ClassFormatError):
        parse_class(_assemble(pool, this_class=2))
    # Class -> #0 (never a valid Utf8 entry).
    pool = _cp(3, _utf8(b"A"), b"\x07\x00\x00")
    with pytest.raises(ClassFormatError):
        parse_class(_assemble(pool, this_class=2))
    # Class -> Utf8 entry? No: Class pointing to another Class is not Utf8.
    pool = _cp(3, _utf8(b"A"), b"\x07\x00\x01")
    with pytest.raises(ClassFormatError):
        parse_class(_assemble(pool, this_class=1))


def test_out_of_range_class_references_raise_format_error() -> None:
    # this_class out of range.
    with pytest.raises(ClassFormatError):
        parse_class(_assemble(_minimal_pool(), this_class=99))
    # super_class out of range.
    with pytest.raises(ClassFormatError):
        parse_class(_assemble(_minimal_pool(), this_class=2, super_class=99))
    # super_class points at a Utf8, not a Class.
    with pytest.raises(ClassFormatError):
        parse_class(_assemble(_minimal_pool(), this_class=2, super_class=1))
    # Interface index out of range.
    with pytest.raises(ClassFormatError):
        parse_class(_assemble(_minimal_pool(), this_class=2, interfaces=(99,)))


def test_out_of_range_member_and_attribute_indices_raise_format_error() -> None:
    # One field whose name index is out of range.
    field = struct.pack(">H", 1) + struct.pack(">HHHH", 0x0001, 99, 1, 0)
    with pytest.raises(ClassFormatError):
        parse_class(_assemble(_minimal_pool(), fields_raw=field))
    # One field whose descriptor index is out of range.
    field = struct.pack(">H", 1) + struct.pack(">HHHH", 0x0001, 1, 99, 0)
    with pytest.raises(ClassFormatError):
        parse_class(_assemble(_minimal_pool(), fields_raw=field))
    # One method whose name index is out of range.
    method = struct.pack(">H", 1) + struct.pack(">HHHH", 0x0001, 99, 1, 0)
    with pytest.raises(ClassFormatError):
        parse_class(_assemble(_minimal_pool(), methods_raw=method))
    # Class attribute with an out-of-range name index.
    attrs = struct.pack(">H", 1) + struct.pack(">HI", 99, 0)
    with pytest.raises(ClassFormatError):
        parse_class(_assemble(_minimal_pool(), attrs_raw=attrs))


def test_attribute_lengths_overflowing_class_size_raise_format_error() -> None:
    # Class attribute (SourceFile) claiming 0xFFFFFFFF bytes.
    pool = _cp(3, _utf8(b"A"), b"\x07\x00\x01", _utf8(b"SourceFile"))
    attrs = struct.pack(">H", 1) + struct.pack(">HI", 4, 0xFFFFFFFF)
    with pytest.raises(ClassFormatError):
        parse_class(_assemble(pool, attrs_raw=attrs))
    # Field attribute claiming more bytes than remain.
    field = (
        struct.pack(">H", 1)
        + struct.pack(">HHHH", 0x0001, 1, 1, 1)
        + struct.pack(">HI", 1, 0xFFFFFFFF)
    )
    with pytest.raises(ClassFormatError):
        parse_class(_assemble(_minimal_pool(), fields_raw=field))


def test_source_file_attribute_with_bad_index_raises_format_error() -> None:
    pool = _cp(3, _utf8(b"A"), b"\x07\x00\x01", _utf8(b"SourceFile"))
    # Layout: attr_name=4, attr_len=2, then a u2 SourceFile index of 99.
    attrs = struct.pack(">H", 1) + struct.pack(">HI", 4, 2) + struct.pack(">H", 99)
    with pytest.raises(ClassFormatError):
        parse_class(_assemble(pool, attrs_raw=attrs))


def test_long_and_double_at_pool_edge_do_not_overflow() -> None:
    # #1 Long occupies slots 1 and 2, #3 Utf8, #4 Class -> #3.
    pool = _cp(
        5,
        b"\x05" + struct.pack(">q", -1),
        _utf8(b"A"),
        b"\x07\x00\x03",
    )
    info = parse_class(_assemble(pool, this_class=4))
    assert info.name == "A"
    # Long as the final slot in a pool with no room for the second half.
    bad_pool = _cp(2, b"\x05" + struct.pack(">q", 1))
    with pytest.raises(ClassFormatError):
        parse_class(_assemble(bad_pool, this_class=1))


def test_random_bytes_and_mutations_only_raise_format_error() -> None:
    rng = random.Random(0x5EED)
    for _ in range(500):
        data = rng.randbytes(rng.randint(0, 512))
        _only_format_errors(data)

    valid = _first_sample_class()
    for _ in range(250):
        mutated = bytearray(valid)
        for _ in range(rng.randint(1, 8)):
            mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        if rng.random() < 0.25:
            mutated = mutated[: rng.randrange(len(mutated) + 1)]
        _only_format_errors(bytes(mutated))
