"""A small, dependency-free Java class file reader.

Only what fingerprinting needs is decoded: names, descriptors, access flags,
string constants and attribute names. Code arrays are skipped, not parsed.

This is the read-only inspection model (`scan`/`unpack`). `patch.py` keeps its
own lossless full class reader/writer for mutation (byte-identical round-trip,
raw constant-pool and attribute preservation); the split and the authoritative
side for each job are documented in `patch.py`'s "Class model" section. The
two modules deliberately do not import each other.

The parser is deliberately strict about structure and lazy about meaning: a
class that does not match the format raises ClassFormatError instead of
returning half-filled fields.
"""

from __future__ import annotations

import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional

from . import zip as ziputil

MAGIC = 0xCAFEBABE

ACC_PUBLIC = 0x0001
ACC_PRIVATE = 0x0002
ACC_PROTECTED = 0x0004
ACC_STATIC = 0x0008
ACC_FINAL = 0x0010
ACC_SUPER = 0x0020
ACC_SYNCHRONIZED = 0x0020
ACC_VOLATILE = 0x0040
ACC_BRIDGE = 0x0040
ACC_TRANSIENT = 0x0080
ACC_VARARGS = 0x0080
ACC_NATIVE = 0x0100
ACC_INTERFACE = 0x0200
ACC_ABSTRACT = 0x0400
ACC_STRICT = 0x0800
ACC_SYNTHETIC = 0x1000
ACC_ANNOTATION = 0x2000
ACC_ENUM = 0x4000
ACC_MODULE = 0x8000

CP_UTF8 = 1
CP_INTEGER = 3
CP_FLOAT = 4
CP_LONG = 5
CP_DOUBLE = 6
CP_CLASS = 7
CP_STRING = 8
CP_FIELDREF = 9
CP_METHODREF = 10
CP_INTERFACE_METHODREF = 11
CP_NAME_AND_TYPE = 12
CP_METHOD_HANDLE = 15
CP_METHOD_TYPE = 16
CP_DYNAMIC = 17
CP_INVOKE_DYNAMIC = 18
CP_MODULE = 19
CP_PACKAGE = 20

# Attribute bodies are skipped, so only the name index and length are read.
_ATTRIBUTE_NAMES_OF_INTEREST = {
    "SourceFile",
    "Signature",
    "InnerClasses",
    "EnclosingMethod",
    "RuntimeVisibleAnnotations",
    "RuntimeInvisibleAnnotations",
    "BootstrapMethods",
    "NestMembers",
    "Record",
    "PermittedSubclasses",
}

MAX_STRINGS_PER_CLASS = 300
MAX_UTF8_PER_CLASS = 400


class ClassFormatError(Exception):
    """The bytes do not describe a class file this parser understands."""


class _Reader:
    __slots__ = ("data", "pos", "size")

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0
        self.size = len(data)

    def _need(self, n: int) -> None:
        if self.pos + n > self.size:
            raise ClassFormatError(
                f"truncated at {self.pos} (need {n}, have {self.size - self.pos})"
            )

    def u1(self) -> int:
        self._need(1)
        value = self.data[self.pos]
        self.pos += 1
        return value

    def u2(self) -> int:
        self._need(2)
        value = struct.unpack_from(">H", self.data, self.pos)[0]
        self.pos += 2
        return value

    def u4(self) -> int:
        self._need(4)
        value = struct.unpack_from(">I", self.data, self.pos)[0]
        self.pos += 4
        return value

    def i4(self) -> int:
        self._need(4)
        value = struct.unpack_from(">i", self.data, self.pos)[0]
        self.pos += 4
        return value

    def i8(self) -> int:
        self._need(8)
        value = struct.unpack_from(">q", self.data, self.pos)[0]
        self.pos += 8
        return value

    def f4(self) -> float:
        self._need(4)
        value = struct.unpack_from(">f", self.data, self.pos)[0]
        self.pos += 4
        return value

    def f8(self) -> float:
        self._need(8)
        value = struct.unpack_from(">d", self.data, self.pos)[0]
        self.pos += 8
        return value

    def take(self, n: int) -> bytes:
        self._need(n)
        value = self.data[self.pos : self.pos + n]
        self.pos += n
        return value

    def skip(self, n: int) -> None:
        self._need(n)
        self.pos += n


def _decode_modified_utf8(raw: bytes) -> str:
    # Modified UTF-8 encodes NUL as C0 80 and supplementary characters as
    # surrogate pairs. Replacing the NUL form is enough for name and string
    # recovery; anything undecodable becomes U+FFFD rather than an exception.
    if b"\xc0\x80" in raw:
        raw = raw.replace(b"\xc0\x80", b"\x00")
    return raw.decode("utf-8", "replace")


def _parse_constant_pool(reader: _Reader) -> list[Optional[tuple]]:
    count = reader.u2()
    pool: list[Optional[tuple]] = [None] * count
    index = 1
    while index < count:
        tag = reader.u1()
        if tag == CP_UTF8:
            length = reader.u2()
            pool[index] = (CP_UTF8, _decode_modified_utf8(reader.take(length)))
        elif tag == CP_INTEGER:
            pool[index] = (CP_INTEGER, reader.i4())
        elif tag == CP_FLOAT:
            pool[index] = (CP_FLOAT, reader.f4())
        elif tag == CP_LONG:
            pool[index] = (CP_LONG, reader.i8())
            index += 1
        elif tag == CP_DOUBLE:
            pool[index] = (CP_DOUBLE, reader.f8())
            index += 1
        elif tag == CP_CLASS:
            pool[index] = (CP_CLASS, reader.u2())
        elif tag == CP_STRING:
            pool[index] = (CP_STRING, reader.u2())
        elif tag in (CP_FIELDREF, CP_METHODREF, CP_INTERFACE_METHODREF):
            pool[index] = (tag, (reader.u2(), reader.u2()))
        elif tag == CP_NAME_AND_TYPE:
            pool[index] = (CP_NAME_AND_TYPE, (reader.u2(), reader.u2()))
        elif tag == CP_METHOD_HANDLE:
            pool[index] = (CP_METHOD_HANDLE, (reader.u1(), reader.u2()))
        elif tag == CP_METHOD_TYPE:
            pool[index] = (CP_METHOD_TYPE, reader.u2())
        elif tag in (CP_DYNAMIC, CP_INVOKE_DYNAMIC):
            pool[index] = (tag, (reader.u2(), reader.u2()))
        elif tag in (CP_MODULE, CP_PACKAGE):
            pool[index] = (tag, reader.u2())
        else:
            raise ClassFormatError(f"unknown constant pool tag {tag} at index {index}")
        index += 1
    return pool


@dataclass
class ClassInfo:
    name: str
    super_name: Optional[str]
    interfaces: tuple[str, ...]
    access: int
    major: int
    minor: int
    fields: tuple[tuple[str, str, int], ...] = field(default_factory=tuple)
    methods: tuple[tuple[str, str, int], ...] = field(default_factory=tuple)
    strings: tuple[str, ...] = field(default_factory=tuple)
    utf8: tuple[str, ...] = field(default_factory=tuple)
    attrs: tuple[str, ...] = field(default_factory=tuple)
    source_file: Optional[str] = None
    signature: Optional[str] = None

    @property
    def package(self) -> str:
        return self.name.rsplit("/", 1)[0] if "/" in self.name else ""

    @property
    def simple_name(self) -> str:
        return self.name.rsplit("/", 1)[-1]

    @property
    def is_interface(self) -> bool:
        return bool(self.access & ACC_INTERFACE)

    @property
    def is_abstract(self) -> bool:
        return bool(self.access & ACC_ABSTRACT)

    @property
    def is_enum(self) -> bool:
        return bool(self.access & ACC_ENUM)

    @property
    def is_module(self) -> bool:
        return bool(self.access & ACC_MODULE)

    @property
    def is_synthetic(self) -> bool:
        return bool(self.access & ACC_SYNTHETIC)

    @property
    def native_methods(self) -> tuple[str, ...]:
        return tuple(name for name, _desc, access in self.methods if access & ACC_NATIVE)

    def summary(self) -> dict:
        return {
            "name": self.name,
            "super": self.super_name,
            "interfaces": list(self.interfaces),
            "access": self.access,
            "major": self.major,
            "minor": self.minor,
            "fields": len(self.fields),
            "methods": len(self.methods),
            "native_methods": list(self.native_methods),
            "source_file": self.source_file,
            "attrs": list(self.attrs),
            "strings": list(self.strings),
        }


def parse_class(data: bytes) -> ClassInfo:
    reader = _Reader(data)
    magic = reader.u4()
    if magic != MAGIC:
        raise ClassFormatError(f"bad magic 0x{magic:08X}")
    minor = reader.u2()
    major = reader.u2()
    pool = _parse_constant_pool(reader)

    def utf8(index: int) -> str:
        entry = pool[index] if 0 < index < len(pool) else None
        if entry is None or entry[0] != CP_UTF8:
            raise ClassFormatError(f"constant {index} is not Utf8")
        return entry[1]

    def class_name(index: int) -> str:
        entry = pool[index] if 0 < index < len(pool) else None
        if entry is None or entry[0] != CP_CLASS:
            raise ClassFormatError(f"constant {index} is not Class")
        return utf8(entry[1])

    access = reader.u2()
    this_name = class_name(reader.u2())
    super_index = reader.u2()
    super_name = class_name(super_index) if super_index else None
    interface_count = reader.u2()
    interfaces = tuple(class_name(reader.u2()) for _ in range(interface_count))

    def read_members() -> tuple[tuple[str, str, int], ...]:
        count = reader.u2()
        members: list[tuple[str, str, int]] = []
        for _ in range(count):
            member_access = reader.u2()
            name = utf8(reader.u2())
            desc = utf8(reader.u2())
            attr_count = reader.u2()
            for _ in range(attr_count):
                reader.u2()
                reader.skip(reader.u4())
            members.append((name, desc, member_access))
        return tuple(members)

    fields = read_members()
    methods = read_members()

    attr_names: list[str] = []
    source_file: Optional[str] = None
    signature: Optional[str] = None
    class_attr_count = reader.u2()
    for _ in range(class_attr_count):
        attr_name = utf8(reader.u2())
        attr_len = reader.u4()
        attr_names.append(attr_name)
        start = reader.pos
        if attr_name == "SourceFile" and attr_len >= 2:
            source_file = utf8(reader.u2())
        elif attr_name == "Signature" and attr_len >= 2:
            signature = utf8(reader.u2())
        reader.pos = start + attr_len
        if reader.pos > reader.size:
            raise ClassFormatError("attribute length exceeds class size")

    strings: list[str] = []
    seen: set[str] = set()
    utf8_values: list[str] = []
    utf8_seen: set[str] = set()
    for entry in pool:
        if entry is None:
            continue
        if entry[0] == CP_STRING:
            try:
                value = utf8(entry[1])
            except ClassFormatError:
                continue
            if value and value not in seen:
                seen.add(value)
                strings.append(value)
                if len(strings) >= MAX_STRINGS_PER_CLASS:
                    break
        elif entry[0] == CP_UTF8:
            value = entry[1]
            if value and value not in utf8_seen and len(utf8_values) < MAX_UTF8_PER_CLASS:
                utf8_seen.add(value)
                utf8_values.append(value)

    return ClassInfo(
        name=this_name,
        super_name=super_name,
        interfaces=interfaces,
        access=access,
        major=major,
        minor=minor,
        fields=fields,
        methods=methods,
        strings=tuple(strings),
        utf8=tuple(utf8_values),
        attrs=tuple(attr_names),
        source_file=source_file,
        signature=signature,
    )


@dataclass
class JarEntry:
    name: str
    size: int
    is_class: bool
    is_directory: bool
    is_multi_release: bool


def list_entries(path: Path) -> list[JarEntry]:
    entries: list[JarEntry] = []
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            name = ziputil.normalize_entry_name(info.filename)
            entries.append(
                JarEntry(
                    name=name,
                    size=info.file_size,
                    is_class=name.endswith(".class"),
                    is_directory=info.is_dir(),
                    is_multi_release=ziputil.multi_release_parts(name) is not None,
                )
            )
    return entries


def iter_classes(
    path: Path, include_multi_release: bool = False
) -> Iterator[tuple[str, Optional[ClassInfo], Optional[str]]]:
    """Yield (entry name, parsed class or None, error text or None).

    Without ``include_multi_release`` the effective class set is used: duplicate
    names keep the first occurrence and multi-release entries resolve to the
    newest version supported by the runtime (``XTRAX_RUNTIME_MAJOR`` or Java
    21). With it, every class entry (including shadowed ones) is yielded.
    """
    with zipfile.ZipFile(path) as zf:
        infos = zf.infolist()
        if include_multi_release:
            selected = [
                (info, ziputil.normalize_entry_name(info.filename))
                for info in infos
                if not info.is_dir()
                and ziputil.normalize_entry_name(info.filename).endswith(".class")
            ]
        else:
            selected = ziputil.plan_classes(infos, zf=zf).effective
        for info, display_name in selected:
            if ziputil.is_zip_encrypted(info):
                yield display_name, None, "read error: zip entry is encrypted"
                continue
            try:
                data = zf.open(info, "r").read()
            except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
                yield display_name, None, f"read error: {exc}"
                continue
            try:
                yield display_name, parse_class(data), None
            except (
                ClassFormatError,
                struct.error,
                IndexError,
                UnicodeDecodeError,
            ) as exc:
                yield display_name, None, f"parse error: {exc}"


def read_manifest(path: Path) -> dict[str, str]:
    with zipfile.ZipFile(path) as zf:
        info = None
        for candidate in zf.infolist():
            if ziputil.normalize_entry_name(candidate.filename) == "META-INF/MANIFEST.MF":
                info = candidate
                break
        if info is None or ziputil.is_zip_encrypted(info):
            return {}
        try:
            raw = zf.open(info, "r").read()
        except (KeyError, OSError, zipfile.BadZipFile, RuntimeError):
            return {}
    text = raw.decode("utf-8", "replace")
    out: dict[str, str] = {}
    current: Optional[str] = None
    for line in text.splitlines():
        if line.startswith(" ") and current:
            out[current] = out.get(current, "") + line[1:]
            continue
        if ":" in line:
            key, _, value = line.partition(":")
            current = key.strip()
            out[current] = value.strip()
        else:
            current = None
    return out
