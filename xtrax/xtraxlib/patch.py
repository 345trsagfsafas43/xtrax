"""Declarative bytecode patch rule engine for jar files.

Rules are JSON. Two rule kinds are supported:

`method_body`
    Replaces a method's Code attribute body with the supplied bytecode bytes.
    Fields: `class` (internal or dotted name), `method`, `descriptor`,
    `replacement` (hex bytes), optional `pattern` (hex bytes that must equal the
    current body exactly), optional `max_stack`/`max_locals` (defaults preserve
    the originals), optional `keep_code_attributes` (default false; stale
    StackMapTable/LineNumberTable/LocalVariableTable are dropped because their
    offsets describe the old code), optional `optional` (default false; see
    outcome semantics below). AUDIT XT-07: `keep_code_attributes: true` is
    now rejected outright for `method_body` rules — preserved offset-bearing
    attributes would describe the old bytecode, and this engine cannot remap
    them. Use straight-line bytecode (attributes dropped) instead.

    `replacement` is validated when the rule is loaded (see
    `validate_replacement_code`). The bytes are decoded as JVM instructions;
    a truncated instruction, an unknown/reserved opcode (0xCA-0xFF), an invalid
    `wide` prefix, a malformed `tableswitch`/`lookupswitch`, or a branch target
    that is out of bounds or does not land on an instruction boundary makes the
    rule malformed (`RuleError` -> `errors`/`load_errors`). Control-flow
    instructions (`if*` 0x99-0xA6, `ifnull`/`ifnonnull` 0xC6/0xC7, `goto` 0xA7,
    `jsr` 0xA8, `ret` 0xA9, `tableswitch` 0xAA, `lookupswitch` 0xAB, `goto_w`
    0xC8, `jsr_w` 0xC9) are rejected, because this engine does not generate a
    StackMapTable: a branchy body with the old attribute table dropped fails
    JVM verification (`-Xverify:all`). `keep_code_attributes: true` is rejected
    outright (audit XT-07): preserving offset-bearing attributes unchanged
    would leave StackMapTable/LineNumberTable/LocalVariableTable describing
    the old bytecode. `athrow`, `invoke*`, field access,
    `new`, `ldc*`, `wide`, and the return instructions are not control-flow
    branches and are always allowed.

`string_constant`
    Repoints matching CONSTANT_String entries at a fresh CONSTANT_Utf8 holding
    the replacement text, so other constant-pool users of the old Utf8 are
    untouched. Fields: `from`, `to`, optional `class`, optional `entry`
    (exact jar entry path), optional `limit` (max rewrites per class), optional
    `optional` (default false).

Every applied rule records what it replaced (original code bytes, limits and
class hash, or original string value and constant-pool indices) alongside the
patched values in the stage result.

Class model
-----------
This module carries its own lossless full class-file reader/writer
(`_parse_class`/`_write_class`) instead of reusing `classfile.py`. The two have
different jobs: `classfile.py` is the read-only analysis parser used by
`scan`/`unpack` (it decodes names, descriptors and attributes and skips code
arrays), whereas `patch.py` must mutate a class and re-serialize it
byte-identically when nothing changes, preserving every constant-pool entry,
unknown attribute and raw byte order. `patch.py`'s model is authoritative for
mutation; `classfile.py`'s is authoritative for inspection. Neither imports the
other. The byte-identical round-trip is pinned by
`test_roundtrip_is_byte_identical_for_plain_classes` in `test_patch.py`.

Outcome semantics
-----------------
Each rule ends in exactly one outcome:

`applied`
    The rule matched and changed bytes. Recorded in `applied`.

`skipped` (by design)
    The rule was deliberately not applied: `from == to` (`no_change`), extra
    occurrences beyond a `limit` (`limit_reached`), or a miss on a rule marked
    `"optional": true`. Recorded in `skipped` with `"outcome": "skipped"`.

`missed`
    The rule targeted a class, entry, method, string or `pattern` that did not
    exist or did not match (`class_not_found`, `method_not_found`, `no_code`,
    `pattern_mismatch`, `no_match`) and was not marked optional. Recorded in
    `skipped` with `"outcome": "missed"` and, for convenience, in `missed`.

`error`
    The rule was malformed, duplicated, its replacement bytecode failed the
    pre-flight bytecode validation, or its class could not be parsed.
    Recorded in `errors`.

The legacy `skipped` list keeps every non-applied rule record (rule info and
`reason`); each carries `outcome`. Counts: `applied_count`, `missed_count`
(records with outcome "missed"), `skipped_count` (records with outcome
"skipped"), `error_count`. Invariants: `len(missed) == missed_count`,
`len(skipped) == missed_count + skipped_count`.

`status` is one of `error`, `missed`, `empty`, `noop`, `applied` (first match
wins). `ok` is true only when the patching pipeline succeeded with no missed
and no errored rules and the document was not empty — that is, `status` is
`applied` (all rules applied or skipped by design) or `noop` (every rule
skipped by design). A rules document with zero rules is `status: "empty"` and
`ok: false`. When any rule applied and another missed, `ok` is false, `status`
is `"missed"`, and the patched jar containing only the applied subset is still
written and reported in `patched_jar`. The CLI still exits 0 with the JSON
result in all of these cases; `ok: false` is a stage outcome, not a crash.
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from . import paths
from .classfile import (
    CP_CLASS,
    CP_DOUBLE,
    CP_DYNAMIC,
    CP_FIELDREF,
    CP_FLOAT,
    CP_INTEGER,
    CP_INTERFACE_METHODREF,
    CP_INVOKE_DYNAMIC,
    CP_LONG,
    CP_METHOD_HANDLE,
    CP_METHOD_TYPE,
    CP_METHODREF,
    CP_MODULE,
    CP_NAME_AND_TYPE,
    CP_PACKAGE,
    CP_STRING,
    CP_UTF8,
    MAGIC,
    ClassFormatError,
    _Reader,
)
from .util import read_json, sha256_file

PATCH_VERSION = "1"


class RuleError(ValueError):
    """A single rule is malformed."""


# ── bytecode pre-flight validation ────────────────────────────────────────

# Control-flow opcodes: conditional/unconditional branches, switches, and the
# legacy subroutine instructions. These define extra entry points in the Code
# attribute and (except for jsr/ret, which are legacy) require StackMapTable
# frames at their targets on class file version >= 50. This engine never
# generates frames, so a body using one is only safe when the original Code
# sub-attributes are preserved (`keep_code_attributes: true`).
_BRANCH_OPCODES: dict[int, str] = {
    0x99: "ifeq",
    0x9A: "ifne",
    0x9B: "iflt",
    0x9C: "ifge",
    0x9D: "ifgt",
    0x9E: "ifle",
    0x9F: "if_icmpeq",
    0xA0: "if_icmpne",
    0xA1: "if_icmplt",
    0xA2: "if_icmpge",
    0xA3: "if_icmpgt",
    0xA4: "if_icmple",
    0xA5: "if_acmpeq",
    0xA6: "if_acmpne",
    0xA7: "goto",
    0xA8: "jsr",
    0xA9: "ret",
    0xAA: "tableswitch",
    0xAB: "lookupswitch",
    0xC6: "ifnull",
    0xC7: "ifnonnull",
    0xC8: "goto_w",
    0xC9: "jsr_w",
}

_BRANCH16_OPS = frozenset(range(0x99, 0xA9))  # signed 16-bit branch offset
_BRANCH32_OPS = frozenset({0xC8, 0xC9})  # signed 32-bit branch offset
_WIDE_INDEX_OPS = frozenset(range(0x15, 0x1A)) | frozenset(range(0x36, 0x3B))
_WIDE_IINC = 0x84


def _build_fixed_lengths() -> bytes:
    """Bytes table: opcode -> instruction length; 0 marks variable/unsupported."""
    lengths = bytearray(256)
    for op in range(0xCA):
        lengths[op] = 1
    lengths[0x10] = 2  # bipush
    lengths[0x12] = 2  # ldc
    for op in range(0x15, 0x1A):  # iload..aload (u1 index)
        lengths[op] = 2
    for op in range(0x36, 0x3B):  # istore..astore (u1 index)
        lengths[op] = 2
    lengths[0xA9] = 2  # ret (u1 index)
    lengths[0xBC] = 2  # newarray
    for op in (0x11, 0x13, 0x14, 0x84, 0xBB, 0xBD, 0xC0, 0xC1, 0xC6, 0xC7):
        lengths[op] = 3  # sipush, ldc_w, ldc2_w, iinc, new, anewarray, checkcast, ...
    for op in range(0x99, 0xA9):  # if*, goto, jsr (s2 offset)
        lengths[op] = 3
    for op in range(0xB2, 0xB9):  # getstatic..putfield, invokevirtual..invokestatic
        lengths[op] = 3
    lengths[0xC5] = 4  # multianewarray
    lengths[0xB9] = 5  # invokeinterface
    lengths[0xBA] = 5  # invokedynamic
    lengths[0xC8] = 5  # goto_w
    lengths[0xC9] = 5  # jsr_w
    lengths[0xAA] = 0  # tableswitch: variable
    lengths[0xAB] = 0  # lookupswitch: variable
    lengths[0xC4] = 0  # wide: variable prefix
    for op in range(0xCA, 0x100):  # breakpoint/impdep/unused: not valid code
        lengths[op] = 0
    return bytes(lengths)


_FIXED_LENGTHS = _build_fixed_lengths()


@dataclass(frozen=True)
class _Insn:
    offset: int
    opcode: int
    length: int
    targets: tuple[int, ...] = ()


def _opcode_label(opcode: int) -> str:
    name = _BRANCH_OPCODES.get(opcode)
    if name is None:
        return f"0x{opcode:02x}"
    return f"0x{opcode:02x} ({name})"


def _s4(code: bytes, pos: int) -> int:
    return int.from_bytes(code[pos : pos + 4], "big", signed=True)


def _decode_code(code: bytes) -> list[_Insn]:
    """Decode `code` linearly into instructions, raising RuleError on bad bytes."""
    size = len(code)
    if size == 0:
        raise RuleError("replacement code must not be empty")
    insns: list[_Insn] = []
    offset = 0
    while offset < size:
        opcode = code[offset]
        if opcode == 0xAA or opcode == 0xAB:
            # tableswitch / lookupswitch: padding aligns the operands to a
            # 4-byte boundary relative to the start of the code array.
            pad = (4 - ((offset + 1) % 4)) % 4
            pos = offset + 1 + pad
            if pos + 8 > size:
                raise RuleError(
                    f"truncated {_opcode_label(opcode)} at offset {offset}: "
                    f"needs at least {pos + 8 - offset} bytes, {size - offset} available"
                )
            default_delta = _s4(code, pos)
            if opcode == 0xAA:
                low = _s4(code, pos + 4)
                high = _s4(code, pos + 8)
                if low > high:
                    raise RuleError(
                        f"invalid tableswitch at offset {offset}: low {low} > high {high}"
                    )
                count = high - low + 1
                need = 12 + 4 * count
                if pos + need > size:
                    raise RuleError(
                        f"truncated tableswitch at offset {offset}: needs {pos + need - offset} "
                        f"bytes, {size - offset} available"
                    )
                targets = [offset + default_delta]
                for index in range(count):
                    targets.append(offset + _s4(code, pos + 12 + 4 * index))
                length = pos + need - offset
            else:
                npairs = _s4(code, pos + 4)
                if npairs < 0:
                    raise RuleError(
                        f"invalid lookupswitch at offset {offset}: negative pair count {npairs}"
                    )
                need = 8 + 8 * npairs
                if pos + need > size:
                    raise RuleError(
                        f"truncated lookupswitch at offset {offset}: needs {pos + need - offset} "
                        f"bytes, {size - offset} available"
                    )
                targets = [offset + default_delta]
                for index in range(npairs):
                    targets.append(offset + _s4(code, pos + 8 + 8 * index + 4))
                length = pos + need - offset
            insns.append(_Insn(offset, opcode, length, tuple(targets)))
            offset += length
            continue
        if opcode == 0xC4:
            # wide prefix: widens a load/store index (4 bytes total) or iinc
            # (6 bytes total); any other sub-opcode is malformed.
            if offset + 2 > size:
                raise RuleError(
                    f"truncated wide instruction at offset {offset}: "
                    f"needs at least 2 bytes, {size - offset} available"
                )
            sub = code[offset + 1]
            if sub == _WIDE_IINC:
                length = 6
            elif sub in _WIDE_INDEX_OPS:
                length = 4
            else:
                raise RuleError(
                    f"invalid wide prefix at offset {offset}: 0x{sub:02x} is not a "
                    "load/store or iinc opcode"
                )
            if offset + length > size:
                raise RuleError(
                    f"truncated wide instruction at offset {offset}: needs {length} bytes, "
                    f"{size - offset} available"
                )
            insns.append(_Insn(offset, opcode, length))
            offset += length
            continue
        length = _FIXED_LENGTHS[opcode]
        if length == 0:
            raise RuleError(f"unknown or reserved opcode 0x{opcode:02x} at offset {offset}")
        if offset + length > size:
            raise RuleError(
                f"truncated instruction {_opcode_label(opcode)} at offset {offset}: "
                f"needs {length} bytes, {size - offset} available"
            )
        targets: tuple[int, ...] = ()
        if opcode in _BRANCH16_OPS:
            delta = int.from_bytes(code[offset + 1 : offset + 3], "big", signed=True)
            targets = (offset + delta,)
        elif opcode in _BRANCH32_OPS:
            delta = _s4(code, offset + 1)
            targets = (offset + delta,)
        insns.append(_Insn(offset, opcode, length, targets))
        offset += length
    return insns


def validate_replacement_code(code: bytes, *, keep_code_attributes: bool = False) -> None:
    """Validate `method_body` replacement bytecode before the class is written.

    Decodes every instruction, verifies branch/switch targets land on an
    instruction boundary inside the code array, then rejects control-flow
    instructions, because this engine drops the StackMapTable on replacement
    and cannot generate frames for new branch targets. `keep_code_attributes`
    is accepted for call-site compatibility but a true value is now rejected
    (audit XT-07): stale offset-bearing attributes must never survive a code
    change. Raises `RuleError` (a `ValueError`) with the offending opcode and
    offset; returns None when the code is usable.
    """
    insns = _decode_code(code)
    size = len(code)
    boundaries = {insn.offset for insn in insns}
    for insn in insns:
        for target in insn.targets:
            if target < 0 or target >= size:
                raise RuleError(
                    f"branch target {target} of {_opcode_label(insn.opcode)} at offset "
                    f"{insn.offset} is outside the code bounds [0, {size})"
                )
            if target not in boundaries:
                raise RuleError(
                    f"branch target {target} of {_opcode_label(insn.opcode)} at offset "
                    f"{insn.offset} does not land on an instruction boundary"
                )
    if keep_code_attributes:
        raise RuleError(
            "keep_code_attributes: true is unsupported (audit XT-07): preserved "
            "StackMapTable/LineNumberTable/LocalVariableTable would describe the "
            "old bytecode after replacement; use straight-line bytecode instead"
        )
    for insn in insns:
        if insn.opcode in _BRANCH_OPCODES:
            raise RuleError(
                f"replacement contains control-flow instruction "
                f"{_opcode_label(insn.opcode)} at offset {insn.offset}: StackMapTable "
                "generation is unsupported, so a branchy/switch/jsr/ret body whose old "
                "Code attributes were dropped fails JVM verification (-Xverify:all); "
                "use straight-line bytecode, or set keep_code_attributes: true (existing "
                "Code sub-attributes are preserved unchanged)"
            )


# ── modified UTF-8 ────────────────────────────────────────────────────────


def _decode_mutf8(raw: bytes) -> str:
    """Decode Java Modified UTF-8 (class-file CONSTANT_Utf8 bytes) to str.

    MUTF-8 differs from standard UTF-8 in two ways: U+0000 is written as the
    two-byte form 0xC0 0x80 (a raw 0x00 byte never appears), and supplementary
    characters are written as their UTF-16 surrogate halves, each in 3-byte
    form (6 bytes total). This decoder recombines a high surrogate (D800-DBFF)
    immediately followed by a low surrogate (DC00-DFFF) into one code point.

    Malformed input raises ValueError and nothing else: raw NUL bytes,
    truncated sequences, invalid continuation bytes, overlong 2- or 3-byte
    forms, 4-byte (standard UTF-8) sequences, and lone high or low surrogates.
    """
    if raw.isascii() and b"\x00" not in raw:
        return raw.decode("ascii")

    units: list[int] = []
    pos = 0
    size = len(raw)
    while pos < size:
        lead = raw[pos]
        if lead == 0x00:
            raise ValueError(
                f"raw NUL byte at offset {pos} is not valid modified UTF-8 (use C0 80)"
            )
        if lead < 0x80:
            units.append(lead)
            pos += 1
            continue
        if lead & 0xE0 == 0xC0:
            if pos + 1 >= size:
                raise ValueError(f"truncated 2-byte sequence at offset {pos}")
            cont = raw[pos + 1]
            if cont & 0xC0 != 0x80:
                raise ValueError(f"invalid continuation byte 0x{cont:02X} at offset {pos + 1}")
            cu = ((lead & 0x1F) << 6) | (cont & 0x3F)
            if cu == 0:
                if lead != 0xC0 or cont != 0x80:
                    raise ValueError(f"invalid NUL encoding {lead:02X} {cont:02X} at offset {pos}")
            elif cu < 0x80:
                raise ValueError(f"overlong 2-byte sequence at offset {pos} (U+{cu:04X})")
            units.append(cu)
            pos += 2
            continue
        if lead & 0xF0 == 0xE0:
            if pos + 2 >= size:
                raise ValueError(f"truncated 3-byte sequence at offset {pos}")
            cont1 = raw[pos + 1]
            cont2 = raw[pos + 2]
            if cont1 & 0xC0 != 0x80:
                raise ValueError(f"invalid continuation byte 0x{cont1:02X} at offset {pos + 1}")
            if cont2 & 0xC0 != 0x80:
                raise ValueError(f"invalid continuation byte 0x{cont2:02X} at offset {pos + 2}")
            cu = ((lead & 0x0F) << 12) | ((cont1 & 0x3F) << 6) | (cont2 & 0x3F)
            if cu < 0x800:
                raise ValueError(f"overlong 3-byte sequence at offset {pos} (U+{cu:04X})")
            units.append(cu)
            pos += 3
            continue
        if lead & 0xF8 == 0xF0:
            raise ValueError(
                f"4-byte sequence (lead byte 0x{lead:02X}) at offset {pos} "
                "is not valid modified UTF-8"
            )
        raise ValueError(f"invalid lead byte 0x{lead:02X} at offset {pos}")

    out: list[str] = []
    pos = 0
    total = len(units)
    while pos < total:
        cu = units[pos]
        if 0xD800 <= cu <= 0xDBFF:
            if pos + 1 < total and 0xDC00 <= units[pos + 1] <= 0xDFFF:
                low = units[pos + 1]
                out.append(chr(0x10000 + ((cu - 0xD800) << 10) + (low - 0xDC00)))
                pos += 2
                continue
            raise ValueError(f"lone high surrogate U+{cu:04X} at unit {pos}")
        if 0xDC00 <= cu <= 0xDFFF:
            raise ValueError(f"lone low surrogate U+{cu:04X} at unit {pos}")
        out.append(chr(cu))
        pos += 1
    return "".join(out)


def _encode_mutf8(text: str) -> bytes:
    """Encode str to Java Modified UTF-8.

    Works on UTF-16 code units: U+0000 -> C0 80, U+0001..U+007F -> 1 byte,
    U+0080..U+07FF -> 2 bytes, U+0800..U+FFFF -> 3 bytes. Supplementary code
    points become two 3-byte surrogate halves (6 bytes). A lone surrogate in
    `text` is written as its 3-byte form, matching Java's DataOutputStream
    .writeUTF; `_decode_mutf8` rejects those bytes because they do not form a
    pair.
    """
    out = bytearray()
    units = text.encode("utf-16-be", "surrogatepass")
    for pos in range(0, len(units), 2):
        cu = (units[pos] << 8) | units[pos + 1]
        if 0x0001 <= cu <= 0x007F:
            out.append(cu)
        elif cu <= 0x07FF:
            out.append(0xC0 | (cu >> 6))
            out.append(0x80 | (cu & 0x3F))
        else:
            out.append(0xE0 | (cu >> 12))
            out.append(0x80 | ((cu >> 6) & 0x3F))
            out.append(0x80 | (cu & 0x3F))
    return bytes(out)


# ── full class model (preserves everything not explicitly rewritten) ──────


@dataclass
class _RawAttr:
    name_index: int
    data: bytes


@dataclass
class _CodeAttr:
    name_index: int
    max_stack: int
    max_locals: int
    code: bytes
    exception_table: list[tuple[int, int, int, int]] = field(default_factory=list)
    attrs: list[_RawAttr] = field(default_factory=list)


@dataclass
class _Member:
    access: int
    name_index: int
    desc_index: int
    attrs: list[Any] = field(default_factory=list)


@dataclass
class _ClassFile:
    minor: int
    major: int
    pool: list[Optional[tuple[int, Any]]]
    access: int
    this_class: int
    super_class: int
    interfaces: list[int]
    fields: list[_Member]
    methods: list[_Member]
    attrs: list[_RawAttr]


def _parse_pool(reader: _Reader) -> list[Optional[tuple[int, Any]]]:
    count = reader.u2()
    pool: list[Optional[tuple[int, Any]]] = [None] * count
    index = 1
    while index < count:
        tag = reader.u1()
        if tag == CP_UTF8:
            pool[index] = (tag, reader.take(reader.u2()))
        elif tag in (CP_INTEGER, CP_FLOAT):
            pool[index] = (tag, reader.take(4))
        elif tag in (CP_LONG, CP_DOUBLE):
            pool[index] = (tag, reader.take(8))
            index += 1
        elif tag in (CP_CLASS, CP_STRING, CP_METHOD_TYPE, CP_MODULE, CP_PACKAGE):
            pool[index] = (tag, reader.u2())
        elif tag in (
            CP_FIELDREF,
            CP_METHODREF,
            CP_INTERFACE_METHODREF,
            CP_NAME_AND_TYPE,
            CP_DYNAMIC,
            CP_INVOKE_DYNAMIC,
        ):
            pool[index] = (tag, (reader.u2(), reader.u2()))
        elif tag == CP_METHOD_HANDLE:
            pool[index] = (tag, (reader.u1(), reader.u2()))
        else:
            raise ClassFormatError(f"unknown constant pool tag {tag} at index {index}")
        index += 1
    return pool


def _decode_utf8_entry(pool: list[Optional[tuple[int, Any]]], index: int) -> str:
    entry = pool[index] if 0 < index < len(pool) else None
    if entry is None or entry[0] != CP_UTF8:
        raise ClassFormatError(f"constant {index} is not Utf8")
    try:
        return _decode_mutf8(entry[1])
    except ValueError as exc:
        raise ClassFormatError(f"constant {index} is not valid modified UTF-8: {exc}") from exc


def _utf8_entry_opt(pool: list[Optional[tuple[int, Any]]], index: int) -> Optional[str]:
    entry = pool[index] if 0 < index < len(pool) else None
    if entry is None or entry[0] != CP_UTF8:
        return None
    try:
        return _decode_mutf8(entry[1])
    except ValueError:
        # Attribute-name probing must tolerate malformed constants.
        return None


def _parse_attrs(
    reader: _Reader, pool: list[Optional[tuple[int, Any]]], allow_code: bool
) -> list[Any]:
    count = reader.u2()
    attrs: list[Any] = []
    for _ in range(count):
        name_index = reader.u2()
        length = reader.u4()
        start = reader.pos
        if allow_code and _utf8_entry_opt(pool, name_index) == "Code":
            max_stack = reader.u2()
            max_locals = reader.u2()
            code = reader.take(reader.u4())
            exception_table = [
                (reader.u2(), reader.u2(), reader.u2(), reader.u2()) for _ in range(reader.u2())
            ]
            sub_count = reader.u2()
            sub_attrs: list[_RawAttr] = []
            for _ in range(sub_count):
                sub_name = reader.u2()
                sub_len = reader.u4()
                sub_attrs.append(_RawAttr(sub_name, reader.take(sub_len)))
            if reader.pos != start + length:
                raise ClassFormatError(
                    f"Code attribute length mismatch: header says {length}, parsed {reader.pos - start}"
                )
            attrs.append(
                _CodeAttr(
                    name_index=name_index,
                    max_stack=max_stack,
                    max_locals=max_locals,
                    code=code,
                    exception_table=exception_table,
                    attrs=sub_attrs,
                )
            )
        else:
            attrs.append(_RawAttr(name_index, reader.take(length)))
    return attrs


def _parse_members(
    reader: _Reader, pool: list[Optional[tuple[int, Any]]], is_method: bool
) -> list[_Member]:
    count = reader.u2()
    members: list[_Member] = []
    for _ in range(count):
        access = reader.u2()
        name_index = reader.u2()
        desc_index = reader.u2()
        attrs = _parse_attrs(reader, pool, allow_code=is_method)
        members.append(_Member(access, name_index, desc_index, attrs))
    return members


def _parse_class(data: bytes) -> _ClassFile:
    reader = _Reader(data)
    magic = reader.u4()
    if magic != MAGIC:
        raise ClassFormatError(f"bad magic 0x{magic:08X}")
    minor = reader.u2()
    major = reader.u2()
    pool = _parse_pool(reader)
    access = reader.u2()
    this_class = reader.u2()
    super_class = reader.u2()
    interfaces = [reader.u2() for _ in range(reader.u2())]
    fields = _parse_members(reader, pool, is_method=False)
    methods = _parse_members(reader, pool, is_method=True)
    attrs = _parse_attrs(reader, pool, allow_code=False)
    if reader.pos != reader.size:
        raise ClassFormatError(f"trailing bytes after class structure: {reader.size - reader.pos}")
    return _ClassFile(
        minor=minor,
        major=major,
        pool=pool,
        access=access,
        this_class=this_class,
        super_class=super_class,
        interfaces=interfaces,
        fields=fields,
        methods=methods,
        attrs=attrs,
    )


def _write_attrs(out: bytearray, attrs: list[Any]) -> None:
    out += struct.pack(">H", len(attrs))
    for attr in attrs:
        if isinstance(attr, _CodeAttr):
            body = bytearray()
            body += struct.pack(">HHI", attr.max_stack, attr.max_locals, len(attr.code))
            body += attr.code
            body += struct.pack(">H", len(attr.exception_table))
            for start, end, handler, catch_type in attr.exception_table:
                body += struct.pack(">HHHH", start, end, handler, catch_type)
            _write_attrs(body, attr.attrs)
            out += struct.pack(">HI", attr.name_index, len(body))
            out += body
        else:
            out += struct.pack(">HI", attr.name_index, len(attr.data))
            out += attr.data


def _write_member(out: bytearray, member: _Member) -> None:
    out += struct.pack(">HHH", member.access, member.name_index, member.desc_index)
    _write_attrs(out, member.attrs)


def _write_class(cls: _ClassFile) -> bytes:
    out = bytearray()
    out += struct.pack(">IHH", MAGIC, cls.minor, cls.major)
    out += struct.pack(">H", len(cls.pool))
    for index, entry in enumerate(cls.pool):
        if index == 0 or entry is None:
            continue
        tag, value = entry
        out.append(tag)
        if tag == CP_UTF8:
            out += struct.pack(">H", len(value))
            out += value
        elif tag in (CP_INTEGER, CP_FLOAT, CP_LONG, CP_DOUBLE):
            out += value
        elif tag in (CP_CLASS, CP_STRING, CP_METHOD_TYPE, CP_MODULE, CP_PACKAGE):
            out += struct.pack(">H", value)
        elif tag in (
            CP_FIELDREF,
            CP_METHODREF,
            CP_INTERFACE_METHODREF,
            CP_NAME_AND_TYPE,
            CP_DYNAMIC,
            CP_INVOKE_DYNAMIC,
        ):
            out += struct.pack(">HH", value[0], value[1])
        elif tag == CP_METHOD_HANDLE:
            out += struct.pack(">BH", value[0], value[1])
        else:
            raise ClassFormatError(f"cannot serialize constant pool tag {tag}")
    out += struct.pack(">HHH", cls.access, cls.this_class, cls.super_class)
    out += struct.pack(">H", len(cls.interfaces))
    for interface in cls.interfaces:
        out += struct.pack(">H", interface)
    out += struct.pack(">H", len(cls.fields))
    for member in cls.fields:
        _write_member(out, member)
    out += struct.pack(">H", len(cls.methods))
    for member in cls.methods:
        _write_member(out, member)
    _write_attrs(out, cls.attrs)
    return bytes(out)


# ── rule schema ───────────────────────────────────────────────────────────


def _normalize_class_name(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RuleError(f"{field_name} must be a non-empty string")
    return value.strip().replace(".", "/")


def _hex_bytes(
    value: Any,
    field_name: str,
    *,
    required: bool = True,
    max_len: Optional[int] = None,
) -> Optional[bytes]:
    if value is None:
        if required:
            raise RuleError(f"missing {field_name}")
        return None
    if not isinstance(value, str):
        raise RuleError(f"{field_name} must be a hex string")
    cleaned = "".join(value.split())
    if not cleaned:
        raise RuleError(f"{field_name} must not be empty")
    if len(cleaned) % 2:
        raise RuleError(f"{field_name} must contain whole bytes (even hex digits)")
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise RuleError(f"{field_name} is not valid hex: {exc}") from exc
    if max_len is not None and len(raw) > max_len:
        raise RuleError(f"{field_name} is {len(raw)} bytes (max {max_len})")
    return raw


def _optional_int(value: Any, field_name: str, low: int, high: int) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise RuleError(f"{field_name} must be an integer")
    if not low <= value <= high:
        raise RuleError(f"{field_name} must be in [{low}, {high}]")
    return value


def _normalize_rule(raw: Any, rid: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise RuleError("rule must be a JSON object")
    kind = raw.get("kind")
    optional = raw.get("optional", False)
    if not isinstance(optional, bool):
        raise RuleError("optional must be a boolean")
    if kind == "method_body":
        cls_name = _normalize_class_name(raw.get("class"), "class")
        method = raw.get("method")
        if not isinstance(method, str) or not method:
            raise RuleError("method must be a non-empty string")
        descriptor = raw.get("descriptor")
        if not isinstance(descriptor, str) or not descriptor:
            raise RuleError("descriptor must be a non-empty string")
        replacement = _hex_bytes(raw.get("replacement"), "replacement", max_len=0xFFFF)
        assert replacement is not None
        pattern = _hex_bytes(raw.get("pattern"), "pattern", required=False)
        max_stack = _optional_int(raw.get("max_stack"), "max_stack", 0, 0xFFFF)
        max_locals = _optional_int(raw.get("max_locals"), "max_locals", 0, 0xFFFF)
        keep = raw.get("keep_code_attributes", False)
        if not isinstance(keep, bool):
            raise RuleError("keep_code_attributes must be a boolean")
        validate_replacement_code(replacement, keep_code_attributes=keep)
        entry = raw.get("entry")
        if entry is not None and (not isinstance(entry, str) or not entry):
            raise RuleError("entry must be a non-empty string")
        return {
            "id": rid,
            "kind": kind,
            "class": cls_name,
            "entry": entry,
            "method": method,
            "descriptor": descriptor,
            "replacement": replacement,
            "pattern": pattern,
            "max_stack": max_stack,
            "max_locals": max_locals,
            "keep_code_attributes": keep,
            "optional": optional,
        }
    if kind == "string_constant":
        if "from" not in raw or not isinstance(raw.get("from"), str):
            raise RuleError("from must be a string")
        if "to" not in raw or not isinstance(raw.get("to"), str):
            raise RuleError("to must be a string")
        from_text = raw["from"]
        to_text = raw["to"]
        if len(_encode_mutf8(to_text)) > 0xFFFF:
            raise RuleError("to string exceeds 65535 modified-UTF-8 bytes")
        cls_name = None
        if raw.get("class") is not None:
            cls_name = _normalize_class_name(raw.get("class"), "class")
        entry = raw.get("entry")
        if entry is not None and (not isinstance(entry, str) or not entry):
            raise RuleError("entry must be a non-empty string")
        limit = raw.get("limit")
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
                raise RuleError("limit must be a positive integer")
        return {
            "id": rid,
            "kind": kind,
            "class": cls_name,
            "entry": entry,
            "from": from_text,
            "to": to_text,
            "limit": limit,
            "optional": optional,
        }
    raise RuleError(f"unknown kind {kind!r}")


def load_rules(
    path: Path,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    """Read and validate a rules document.

    Returns (normalized_rules, metadata, load_errors). Malformed individual
    rules (and duplicate ids) stay in the normalized list as
    `{"id", "kind", "error"}` so the engine can report them without losing the
    valid rules around them; the same failures are returned in `load_errors`
    as `{"rule", "kind", "error"}` in document order.
    """
    doc = read_json(path, default=None)
    if doc is None:
        raise ValueError(f"cannot read rules JSON: {path}")
    if isinstance(doc, list):
        raw_rules, meta = doc, {"schema": 1, "name": None}
    elif isinstance(doc, dict):
        schema = doc.get("schema", 1)
        if schema != 1:
            raise ValueError(f"unsupported patch rules schema: {schema!r}")
        raw_rules = doc.get("rules")
        if not isinstance(raw_rules, list):
            raise ValueError("rules document needs a 'rules' list")
        meta = {
            "schema": schema,
            "name": doc.get("name"),
            "note": doc.get("note"),
        }
    else:
        raise ValueError("rules document must be a JSON object or list")

    normalized: list[dict[str, Any]] = []
    load_errors: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, raw in enumerate(raw_rules):
        raw_id = raw.get("id") if isinstance(raw, dict) else None
        rid = raw_id if isinstance(raw_id, str) and raw_id.strip() else f"rule-{index + 1}"
        kind = raw.get("kind") if isinstance(raw, dict) else None
        if rid in seen:
            message = f"duplicate rule id {rid!r}"
            normalized.append({"id": rid, "kind": kind, "error": message})
            load_errors.append({"rule": rid, "kind": kind, "error": message})
            continue
        seen.add(rid)
        try:
            normalized.append(_normalize_rule(raw, rid))
        except RuleError as exc:
            normalized.append({"id": rid, "kind": kind, "error": str(exc)})
            load_errors.append({"rule": rid, "kind": kind, "error": str(exc)})
    return normalized, meta, load_errors


# ── jar helpers ───────────────────────────────────────────────────────────


def _entry_class_name(entry_name: str) -> Optional[str]:
    if not entry_name.endswith(".class"):
        return None
    name = entry_name[: -len(".class")]
    prefix = "META-INF/versions/"
    if name.startswith(prefix):
        rest = name[len(prefix) :]
        parts = rest.split("/", 1)
        if len(parts) == 2 and parts[0].isdigit():
            return parts[1]
        return None
    return name


def _entry_matches(
    entry_name: str, class_name: Optional[str], explicit_entry: Optional[str]
) -> bool:
    if explicit_entry is not None and entry_name != explicit_entry:
        return False
    if class_name is not None:
        return _entry_class_name(entry_name) == class_name
    return True


def _write_patched_jar(
    source: Path,
    infos: list[zipfile.ZipInfo],
    raws: list[bytes],
    changed: dict[int, bytes],
    output_path: Path,
) -> None:
    if output_path.resolve() == source.resolve():
        raise ValueError("output path must differ from the input jar")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = output_path.with_name(output_path.name + ".tmp")
    try:
        with zipfile.ZipFile(tmp, "w") as zout:
            for index, info in enumerate(infos):
                zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                zi.compress_type = (
                    info.compress_type
                    if info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    else zipfile.ZIP_DEFLATED
                )
                zi.external_attr = info.external_attr
                zi.internal_attr = info.internal_attr
                zi.create_system = info.create_system
                zi.comment = info.comment
                zi.extra = info.extra
                if info.is_dir():
                    zout.writestr(zi, b"")
                else:
                    zout.writestr(zi, changed.get(index, raws[index]))
        os.replace(tmp, output_path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _member_name(pool: list[Optional[tuple[int, Any]]], index: int) -> str:
    return _decode_utf8_entry(pool, index)


# ── engine ────────────────────────────────────────────────────────────────


def _signature_entries(infos: list[zipfile.ZipInfo]) -> list[str]:
    """Return top-level META-INF signature artifacts (SF/RSA/DSA/EC/SIG-*)."""
    found: list[str] = []
    for info in infos:
        name = info.filename
        upper = name.upper()
        if not upper.startswith("META-INF/"):
            continue
        rest = upper[len("META-INF/") :]
        if "/" in rest or not rest:
            continue
        if rest.endswith((".SF", ".RSA", ".DSA", ".EC")) or rest.startswith("SIG-"):
            found.append(name)
    return found


def patch_jar(
    jar: Path,
    rules_path: Path,
    output_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Apply a rules document to `jar`, optionally writing the patched jar."""
    started = time.monotonic()
    jar = Path(jar)
    rules_path = Path(rules_path)
    if not jar.is_file():
        raise FileNotFoundError(f"jar not found: {jar}")
    if not rules_path.is_file():
        raise FileNotFoundError(f"rules file not found: {rules_path}")
    rules, meta, load_errors = load_rules(rules_path)
    jar_sha = sha256_file(jar)
    rules_sha = sha256_file(rules_path)
    if output_path is None:
        output_path = paths.jar_work_dir(jar_sha) / "patch" / f"{jar.stem}-patched.jar"
    output_path = Path(output_path)

    with zipfile.ZipFile(jar, "r") as zin:
        infos = zin.infolist()
        raws = [zin.read(info) for info in infos]

    class_indices = [
        i for i, info in enumerate(infos) if not info.is_dir() and info.filename.endswith(".class")
    ]
    parsed: dict[int, _ClassFile] = {}
    dirty: set[int] = set()
    applied: list[dict[str, Any]] = []
    # Non-applied rule records, each tagged with "outcome": "missed" | "skipped".
    skipped: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = list(load_errors)

    def record_outcome(
        rule: dict[str, Any], reason: str, *, miss: bool = True, **context: Any
    ) -> None:
        # A miss on an optional rule is skipped by design, not a failure.
        outcome = "skipped" if rule.get("optional") else "missed"
        if not miss:
            outcome = "skipped"
        entry: dict[str, Any] = {
            "rule": rule["id"],
            "kind": rule["kind"],
            "reason": reason,
            "outcome": outcome,
        }
        entry.update(context)
        skipped.append(entry)

    def parse_entry(index: int) -> _ClassFile:
        cls = parsed.get(index)
        if cls is None:
            cls = _parse_class(raws[index])
            parsed[index] = cls
        return cls

    def original_class_sha(index: int) -> str:
        return hashlib.sha256(raws[index]).hexdigest()

    for rule in rules:
        rid = rule["id"]
        if "error" in rule:
            # Already recorded in errors via load_errors, in document order.
            continue
        kind = rule["kind"]

        if kind == "method_body":
            targets = [
                i
                for i in class_indices
                if _entry_matches(infos[i].filename, rule["class"], rule.get("entry"))
            ]
            if not targets:
                record_outcome(
                    rule,
                    "class_not_found",
                    **{"class": rule["class"], "entry": rule.get("entry")},
                )
                continue
            for index in targets:
                entry_name = infos[index].filename
                try:
                    cls = parse_entry(index)
                except (ClassFormatError, struct.error, IndexError) as exc:
                    errors.append(
                        {
                            "rule": rid,
                            "kind": kind,
                            "entry": entry_name,
                            "error": f"class parse failed: {exc}",
                        }
                    )
                    continue
                hits: list[int] = []
                for method_index, member in enumerate(cls.methods):
                    try:
                        name = _member_name(cls.pool, member.name_index)
                        desc = _member_name(cls.pool, member.desc_index)
                    except ClassFormatError as exc:
                        errors.append(
                            {
                                "rule": rid,
                                "kind": kind,
                                "entry": entry_name,
                                "error": str(exc),
                            }
                        )
                        break
                    if name == rule["method"] and desc == rule["descriptor"]:
                        hits.append(method_index)
                if not hits:
                    record_outcome(
                        rule,
                        "method_not_found",
                        **{
                            "class": rule["class"],
                            "entry": entry_name,
                            "method": rule["method"],
                            "descriptor": rule["descriptor"],
                        },
                    )
                    continue
                if len(hits) > 1:
                    errors.append(
                        {
                            "rule": rid,
                            "kind": kind,
                            "entry": entry_name,
                            "error": "multiple methods match name and descriptor",
                        }
                    )
                    continue
                method = cls.methods[hits[0]]
                code_attr = next((a for a in method.attrs if isinstance(a, _CodeAttr)), None)
                if code_attr is None:
                    record_outcome(
                        rule,
                        "no_code",
                        **{
                            "class": rule["class"],
                            "entry": entry_name,
                            "method": rule["method"],
                            "descriptor": rule["descriptor"],
                        },
                    )
                    continue
                old_code = code_attr.code
                if rule["pattern"] is not None and old_code != rule["pattern"]:
                    record_outcome(
                        rule,
                        "pattern_mismatch",
                        **{
                            "class": rule["class"],
                            "entry": entry_name,
                            "method": rule["method"],
                            "descriptor": rule["descriptor"],
                            "expected": {
                                "code_hex": rule["pattern"].hex(),
                                "code_len": len(rule["pattern"]),
                            },
                            "actual": {
                                "code_hex": old_code.hex(),
                                "code_len": len(old_code),
                                "sha256": hashlib.sha256(old_code).hexdigest(),
                            },
                        },
                    )
                    continue
                old_max_stack = code_attr.max_stack
                old_max_locals = code_attr.max_locals
                new_max_stack = (
                    rule["max_stack"] if rule["max_stack"] is not None else old_max_stack
                )
                new_max_locals = (
                    rule["max_locals"] if rule["max_locals"] is not None else old_max_locals
                )
                old_exc = list(code_attr.exception_table)
                old_sub_attrs = [a.name_index for a in code_attr.attrs]
                code_attr.code = rule["replacement"]
                code_attr.max_stack = new_max_stack
                code_attr.max_locals = new_max_locals
                code_attr.exception_table = []
                if not rule["keep_code_attributes"]:
                    code_attr.attrs = []
                dirty.add(index)
                applied.append(
                    {
                        "rule": rid,
                        "kind": kind,
                        "class": rule["class"],
                        "entry": entry_name,
                        "method": rule["method"],
                        "descriptor": rule["descriptor"],
                        "original": {
                            "code_hex": old_code.hex(),
                            "code_len": len(old_code),
                            "max_stack": old_max_stack,
                            "max_locals": old_max_locals,
                            "exception_table_entries": len(old_exc),
                            "code_attr_sub_attrs": [
                                _utf8_entry_opt(cls.pool, idx) or str(idx) for idx in old_sub_attrs
                            ],
                            "class_sha256": original_class_sha(index),
                        },
                        "patched": {
                            "code_hex": rule["replacement"].hex(),
                            "code_len": len(rule["replacement"]),
                            "max_stack": new_max_stack,
                            "max_locals": new_max_locals,
                        },
                    }
                )
            continue

        if kind == "string_constant":
            targets = [
                i
                for i in class_indices
                if _entry_matches(infos[i].filename, rule["class"], rule.get("entry"))
            ]
            if not targets:
                record_outcome(
                    rule,
                    "class_not_found",
                    **{"class": rule["class"], "entry": rule.get("entry")},
                )
                continue
            if rule["from"] == rule["to"]:
                record_outcome(
                    rule,
                    "no_change",
                    miss=False,
                    **{"from": rule["from"], "to": rule["to"]},
                )
                continue
            any_change = False
            for index in targets:
                entry_name = infos[index].filename
                try:
                    cls = parse_entry(index)
                except (ClassFormatError, struct.error, IndexError) as exc:
                    errors.append(
                        {
                            "rule": rid,
                            "kind": kind,
                            "entry": entry_name,
                            "error": f"class parse failed: {exc}",
                        }
                    )
                    continue
                matching: list[int] = []
                for cp_index in range(1, len(cls.pool)):
                    entry = cls.pool[cp_index]
                    if entry is None or entry[0] != CP_STRING:
                        continue
                    try:
                        value = _decode_utf8_entry(cls.pool, entry[1])
                    except ClassFormatError:
                        # Undecodable string constants never match a rule.
                        continue
                    if value == rule["from"]:
                        matching.append(cp_index)
                limit = rule.get("limit")
                leftover = 0
                if limit is not None and len(matching) > limit:
                    leftover = len(matching) - limit
                    matching = matching[:limit]
                if leftover:
                    # Occurrences deliberately left alone by the rule's limit.
                    record_outcome(
                        rule,
                        "limit_reached",
                        miss=False,
                        **{
                            "class": _entry_class_name(entry_name) or entry_name,
                            "entry": entry_name,
                            "from": rule["from"],
                            "remaining": leftover,
                            "limit": limit,
                        },
                    )
                if not matching:
                    continue
                any_change = True
                new_utf8_index = len(cls.pool)
                cls.pool.append((CP_UTF8, _encode_mutf8(rule["to"])))
                for cp_index in matching:
                    cls.pool[cp_index] = (CP_STRING, new_utf8_index)
                dirty.add(index)
                applied.append(
                    {
                        "rule": rid,
                        "kind": kind,
                        "class": _entry_class_name(entry_name) or entry_name,
                        "entry": entry_name,
                        "from": rule["from"],
                        "to": rule["to"],
                        "occurrences": len(matching),
                        "original": {
                            "value": rule["from"],
                            "constant_pool_indices": list(matching),
                            "class_sha256": original_class_sha(index),
                        },
                        "patched": {
                            "value": rule["to"],
                            "new_utf8_index": new_utf8_index,
                        },
                    }
                )
            if not any_change:
                record_outcome(
                    rule,
                    "no_match",
                    **{
                        "class": rule["class"],
                        "entry": rule.get("entry"),
                        "from": rule["from"],
                    },
                )
            continue

        errors.append({"rule": rid, "kind": kind, "error": f"unknown kind {kind!r}"})

    changed: dict[int, bytes] = {}
    for index in sorted(dirty):
        serialized = _write_class(parsed[index])
        if serialized != raws[index]:
            changed[index] = serialized

    signature_entries = _signature_entries(infos)
    signature_invalidated = bool(changed and signature_entries)
    if signature_invalidated:
        print(
            "xtrax patch: warning: jar is signed; patching changed class bytes, "
            "so these signature entries no longer verify: " + ", ".join(signature_entries),
            file=sys.stderr,
        )

    patched_jar: Optional[str] = None
    patched_sha256: Optional[str] = None
    if changed:
        _write_patched_jar(jar, infos, raws, changed, output_path)
        patched_jar = str(output_path)
        patched_sha256 = sha256_file(output_path)

    missed = [record for record in skipped if record["outcome"] == "missed"]
    skipped_by_design = [record for record in skipped if record["outcome"] == "skipped"]
    if errors:
        status = "error"
    elif missed:
        status = "missed"
    elif not applied and not skipped_by_design:
        status = "empty"
    elif not applied:
        status = "noop"
    else:
        status = "applied"
    ok = status in ("applied", "noop")
    return {
        "stage": "patch",
        "patch_version": PATCH_VERSION,
        "jar": str(jar),
        "sha256": jar_sha,
        "rules": {
            "path": str(rules_path),
            "sha256": rules_sha,
            "schema": meta.get("schema", 1),
            "name": meta.get("name"),
            "count": len(rules),
        },
        "status": status,
        "applied": applied,
        "missed": missed,
        "skipped": skipped,
        "errors": errors,
        "applied_count": len(applied),
        "missed_count": len(missed),
        "skipped_count": len(skipped_by_design),
        "error_count": len(errors),
        "changed_classes": len(changed),
        "changed_entries": [infos[i].filename for i in sorted(changed)],
        "signature_entries": signature_entries,
        "signature_invalidated": signature_invalidated,
        "patched_jar": patched_jar,
        "patched_sha256": patched_sha256,
        "ok": ok,
        "cached": False,
        "seconds": round(time.monotonic() - started, 3),
    }
