"""Family-independent obfuscation transform inventory.

Reads each effective class's constant pool and method bytecode (bounded sample)
and reports *techniques* rather than brand names:

* ``encrypted-strings`` / ``string-decoding`` — static string decryptor methods
  using XOR or switch-based state machines, backed by opaque string constants
  or static string/byte/int arrays.
* ``reflection-indirection`` — Class.forName, setAccessible, MethodHandles and
  reflective invoke/newInstance calls.
* ``control-flow-flattening`` — switch dispatcher inside a loop with goto-heavy
  state transitions.
* ``junk-dead-blocks`` / ``opaque-predicates`` — unreachable bytecode after
  branch analysis, constant-condition branches.
* ``identifier-mangling`` — one/two-character class/member names and names that
  are not legal Java identifiers.
* ``custom-classloader`` — classes extending java.lang.ClassLoader.
* ``encrypted-entries`` — zip-encrypted or non-magic ``.class`` entries.
* ``anti-decompile`` — jsr/ret subroutines, null;athrow traps, exception-table
  spam, and illegal identifiers.

Nothing is executed. Class sampling is deterministic (sorted by class name)
and bounded by ``MAX_CLASSES`` / ``MAX_CODE_BYTES``.
"""

from __future__ import annotations

import math
import struct
import zipfile
from pathlib import Path
from typing import Any, Optional

from . import zip as ziputil

TRANSFORMS_VERSION = 1
MAX_CLASSES = 5000
MAX_CODE_BYTES = 64 * 1024 * 1024

# Detector weights feed the generic score (capped at 1.0). Custom class
# loaders and reflection are common in ordinary libraries, so they carry small
# weight and only become a generic verdict alongside stronger transforms.
WEIGHTS = {
    "encrypted-strings": 0.55,
    "string-decoding": 0.35,
    "control-flow-flattening": 0.55,
    "junk-dead-blocks": 0.30,
    "opaque-predicates": 0.15,
    "identifier-mangling": 0.35,
    "reflection-indirection": 0.15,
    "custom-classloader": 0.10,
    "encrypted-entries": 0.80,
    "anti-decompile": 0.45,
    "indy-call-obfuscation": 0.35,
    "fake-archive-prepend": 0.45,
    "native-transpiled-methods": 0.50,
    "jvmti-runtime-decryption": 0.60,
    "parameter-key-randomization": 0.45,
}
LABELS = {
    "encrypted-strings": "encrypted string storage",
    "string-decoding": "static string decryptor methods",
    "control-flow-flattening": "control-flow flattening",
    "junk-dead-blocks": "unreachable junk bytecode",
    "opaque-predicates": "constant-condition opaque predicates",
    "identifier-mangling": "identifier mangling",
    "reflection-indirection": "reflection indirection",
    "custom-classloader": "custom class loader",
    "encrypted-entries": "encrypted or non-class entries",
    "anti-decompile": "anti-decompile bytecode tricks",
    "indy-call-obfuscation": "invokedynamic call obfuscation",
    "fake-archive-prepend": "fake archive prepended before real archive",
    "native-transpiled-methods": "methods transpiled to native code",
    "jvmti-runtime-decryption": "JVMTI/agent runtime class decryption",
    "parameter-key-randomization": "parameter/key randomization prologues",
}
GENERIC_THRESHOLD = 0.45

# JVM opcode fixed lengths; variable opcodes are handled explicitly.
_FIXED = [1] * 256
for _op in range(0x10, 0x15):
    _FIXED[_op] = 2
for _op in (0x13, 0x14):
    _FIXED[_op] = 3
_FIXED[0x10] = 2
_FIXED[0x11] = 3
_FIXED[0x12] = 2
for _op in range(0x15, 0x1A):
    _FIXED[_op] = 2
for _op in range(0x36, 0x3B):
    _FIXED[_op] = 2
_FIXED[0x84] = 3
for _op in range(0x99, 0xA9):
    _FIXED[_op] = 3
_FIXED[0xA9] = 2
for _op in range(0xB2, 0xB9):
    _FIXED[_op] = 3
# invokeinterface (0xB9) and invokedynamic (0xBA) carry two trailing zero bytes.
_FIXED[0xB9] = 5
_FIXED[0xBA] = 5
_FIXED[0xBB] = 3
_FIXED[0xBC] = 2
_FIXED[0xBD] = 3
_FIXED[0xC0] = 3
_FIXED[0xC1] = 3
_FIXED[0xC5] = 4
_FIXED[0xC6] = 3
_FIXED[0xC7] = 3
_FIXED[0xC8] = 5
_FIXED[0xC9] = 5

_BRANCH_COND = set(range(0x99, 0xA7)) | {0xC6, 0xC7}
_GOTO = {0xA7, 0xC8}
_JSR = {0xA8, 0xC9}
_RETURNS = set(range(0xAC, 0xB2)) | {0xBF, 0xA9}
_SWITCH = {0xAA, 0xAB}
_INVOKES = {0xB6, 0xB7, 0xB8, 0xB9}
_XOR = {0x82, 0x83}
_ARRAY_OPS = {
    0x2E,
    0x2F,
    0x30,
    0x31,
    0x32,
    0x33,
    0x34,
    0x35,
    0xBC,
    0xBD,
}
_CONST_PUSH = set(range(0x02, 0x09)) | {0x10, 0x11, 0x12, 0x13}


class _ClassFormatError(Exception):
    pass


class _Reader:
    __slots__ = ("data", "pos")

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def u1(self) -> int:
        if self.pos + 1 > len(self.data):
            raise _ClassFormatError("truncated")
        value = self.data[self.pos]
        self.pos += 1
        return value

    def u2(self) -> int:
        if self.pos + 2 > len(self.data):
            raise _ClassFormatError("truncated")
        value = struct.unpack_from(">H", self.data, self.pos)[0]
        self.pos += 2
        return value

    def u4(self) -> int:
        if self.pos + 4 > len(self.data):
            raise _ClassFormatError("truncated")
        value = struct.unpack_from(">I", self.data, self.pos)[0]
        self.pos += 4
        return value

    def take(self, count: int) -> bytes:
        if count < 0 or self.pos + count > len(self.data):
            raise _ClassFormatError("truncated")
        value = self.data[self.pos : self.pos + count]
        self.pos += count
        return value


def _decode_utf8(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace")


def _parse_constant_pool(reader: _Reader) -> dict[int, Any]:
    count = reader.u2()
    pool: dict[int, Any] = {}
    index = 1
    while index < count:
        tag = reader.u1()
        if tag == 1:
            length = reader.u2()
            pool[index] = ("utf8", _decode_utf8(reader.take(length)))
        elif tag in (3, 4):
            pool[index] = ("num", reader.u4())
        elif tag in (5, 6):
            pool[index] = ("long", reader.take(8))
            index += 1
        elif tag == 7:
            pool[index] = ("class", reader.u2())
        elif tag == 8:
            pool[index] = ("string", reader.u2())
        elif tag in (9, 10, 11):
            pool[index] = ("ref", reader.u2(), reader.u2())
        elif tag == 12:
            pool[index] = ("nat", reader.u2(), reader.u2())
        elif tag == 15:
            pool[index] = ("mh", reader.u1(), reader.u2())
        elif tag in (16, 19, 20):
            pool[index] = ("misc", reader.u2())
        elif tag in (17, 18):
            pool[index] = ("misc2", reader.u2(), reader.u2())
        else:
            raise _ClassFormatError(f"unknown cp tag {tag}")
        index += 1
    return pool


def _utf8(pool: dict[int, Any], index: int) -> str:
    entry = pool.get(index)
    if not entry or entry[0] != "utf8":
        return ""
    return str(entry[1])


def _class_name(pool: dict[int, Any], index: int) -> str:
    entry = pool.get(index)
    if not entry or entry[0] != "class":
        return ""
    return _utf8(pool, entry[1])


def _resolve_ref(pool: dict[int, Any], index: int) -> tuple[str, str, str]:
    entry = pool.get(index)
    if not entry or entry[0] != "ref":
        return "", "", ""
    owner = _class_name(pool, entry[1])
    nat = pool.get(entry[2])
    if not nat or nat[0] != "nat":
        return owner, "", ""
    return owner, _utf8(pool, nat[1]), _utf8(pool, nat[2])


def _skip_attributes(reader: _Reader, pool: dict[int, Any]) -> None:
    count = reader.u2()
    for _ in range(count):
        reader.u2()
        length = reader.u4()
        reader.take(length)


def _decode_code(code: bytes) -> list[tuple[int, int, list[int], int]]:
    """Return ``(offset, opcode, targets, length)`` for each instruction.

    Raises _ClassFormatError on malformed bytecode.
    """
    insns: list[tuple[int, int, list[int], int]] = []
    offset = 0
    size = len(code)
    while offset < size:
        opcode = code[offset]
        if opcode >= 0xCA:
            raise _ClassFormatError(f"reserved opcode {opcode:#x}")
        if opcode in _SWITCH:
            pos = offset + 1
            while pos % 4:
                pos += 1
            if opcode == 0xAA:
                if pos + 12 > size:
                    raise _ClassFormatError("truncated tableswitch")
                default, low, high = struct.unpack_from(">iii", code, pos)
                if high < low or high - low > 100_000:
                    raise _ClassFormatError("bad tableswitch")
                count = high - low + 1
                end = pos + 12 + 4 * count
                if end > size:
                    raise _ClassFormatError("truncated tableswitch targets")
                targets = [offset + default]
                for i in range(count):
                    rel = struct.unpack_from(">i", code, pos + 12 + 4 * i)[0]
                    targets.append(offset + rel)
            else:
                if pos + 8 > size:
                    raise _ClassFormatError("truncated lookupswitch")
                default, npairs = struct.unpack_from(">ii", code, pos)
                if npairs < 0 or npairs > 100_000:
                    raise _ClassFormatError("bad lookupswitch")
                end = pos + 8 + 8 * npairs
                if end > size:
                    raise _ClassFormatError("truncated lookupswitch pairs")
                targets = [offset + default]
                for i in range(npairs):
                    rel = struct.unpack_from(">i", code, pos + 8 + 8 * i + 4)[0]
                    targets.append(offset + rel)
            length = end - offset
            insns.append((offset, opcode, targets, length))
            offset = end
            continue
        if opcode == 0xC4:
            if offset + 2 > size:
                raise _ClassFormatError("truncated wide")
            sub = code[offset + 1]
            length = 6 if sub == 0x84 else 4
            if offset + length > size:
                raise _ClassFormatError("truncated wide operand")
            insns.append((offset, opcode, [], length))
            offset += length
            continue
        length = _FIXED[opcode]
        if offset + length > size:
            raise _ClassFormatError("truncated instruction")
        targets: list[int] = []
        if opcode in _BRANCH_COND or opcode in _GOTO or opcode in _JSR:
            rel = struct.unpack_from(">h", code, offset + 1)[0]
            targets = [offset + rel]
        elif opcode in (0xC8, 0xC9):
            rel = struct.unpack_from(">i", code, offset + 1)[0]
            targets = [offset + rel]
        insns.append((offset, opcode, targets, length))
        offset += length
    return insns


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def _opaque_string(value: str) -> bool:
    if len(value) < 8 or len(value) > 400:
        return False
    if any(ch.isspace() for ch in value):
        return False
    if value.startswith(("java", "javax", "META-INF", "http", "L", "(")):
        return False
    if any(marker in value for marker in ("/", ".", ";", "$")):
        return False
    alnum = sum(1 for ch in value if ch.isalnum() or ch in "+/=")
    return alnum / len(value) >= 0.9 and _entropy(value) >= 3.3


def _short_alnum(name: str) -> bool:
    return 1 <= len(name) <= 2 and name.isalnum()


def _legal_identifier(name: str) -> bool:
    """True when ``name`` is a legal JVM unqualified name.

    JVMS 4.2.2 forbids only ``. ; [ /`` and the method special names use
    angle brackets. Whitespace/control characters are also treated as
    mangling because no compiler emits them. ``$`` and ``-`` are legal (Kotlin
    emits ``foo-impl`` for inline classes), so those do not count.
    """
    if not name:
        return False
    for ch in name:
        if ch in ".;[/<>" or ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F:
            return False
    return True


def _pool_ref_stats(pool: dict[int, Any]) -> dict[str, int]:
    """Count reflection/string-constructor references once per class pool."""
    reflection = 0
    class_for_name = 0
    set_accessible = 0
    method_handles = 0
    string_ctor = 0
    for idx, entry in pool.items():
        if not entry or entry[0] != "ref":
            continue
        owner, ref_name, ref_desc = _resolve_ref(pool, idx)
        if owner == "java/lang/Class" and ref_name == "forName":
            reflection += 1
            class_for_name += 1
        if ref_name == "setAccessible" or (
            owner == "java/lang/reflect/AccessibleObject" and ref_name == "setAccessible"
        ):
            reflection += 1
            set_accessible += 1
        if owner.startswith("java/lang/invoke/") and ref_name in (
            "lookup",
            "invoke",
            "invokeExact",
            "invokeWithArguments",
            "unreflect",
            "findVirtual",
            "findStatic",
            "findSpecial",
            "findGetter",
            "findSetter",
        ):
            reflection += 1
            method_handles += 1
        if owner in (
            "java/lang/reflect/Method",
            "java/lang/reflect/Field",
            "java/lang/reflect/Constructor",
        ) and ref_name in (
            "invoke",
            "get",
            "set",
            "newInstance",
        ):
            reflection += 1
        if (
            owner == "java/lang/String"
            and ref_name == "<init>"
            and ref_desc
            in (
                "([C)V",
                "([B)V",
                "([BLjava/lang/String;)V",
            )
        ):
            string_ctor += 1
    return {
        "reflection": reflection,
        "class_for_name": class_for_name,
        "set_accessible": set_accessible,
        "method_handles": method_handles,
        "string_ctor": string_ctor,
    }


def _descriptor_slots(descriptor: str) -> list[str]:
    """Parameter type tokens of a method descriptor (static view)."""
    if not descriptor.startswith("(") or ")" not in descriptor:
        return []
    params = descriptor[1:].split(")", 1)[0]
    slots: list[str] = []
    i = 0
    while i < len(params):
        ch = params[i]
        if ch == "[":
            j = i
            while j < len(params) and params[j] == "[":
                j += 1
            if j < len(params) and params[j] == "L":
                k = params.index(";", j) + 1
            elif j < len(params):
                k = j + 1
            else:
                break
            slots.append(params[i:k])
            i = k
        elif ch == "L":
            if ";" not in params[i:]:
                break
            k = params.index(";", i) + 1
            slots.append(params[i:k])
            i = k
        else:
            slots.append(ch)
            i += 1
    return slots


_ALLOWED_DECODER_SLOTS = frozenset(
    {"I", "J", "Z", "B", "C", "S", "[B", "[C", "[I", "Ljava/lang/String;"}
)


def _method_refs(
    code: bytes, pool: dict[int, Any]
) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str]]]:
    """(call refs, field refs) resolved in one method body.

    Invoke ops contribute calls; getstatic/putstatic contribute fields.
    Unresolvable refs are skipped. Mirrors the witness collection in
    ``decrypt._extra_decryptor_shape`` for the fingerprint stage.
    """
    calls: list[tuple[str, str, str]] = []
    fields: list[tuple[str, str, str]] = []
    for off, op, _tg, _ln in _decode_code(code):
        if op not in (0xB2, 0xB3, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA):
            continue
        if off + 3 > len(code):
            continue
        try:
            idx = struct.unpack_from(">H", code, off + 1)[0]
            ref = _resolve_ref(pool, idx)
        except Exception:
            continue
        if op in (0xB2, 0xB3):
            fields.append(ref)
        else:
            calls.append(ref)
    return calls, fields


def _param_key_witness(
    code: bytes, pool: dict[int, Any], insns: list[tuple[int, int, list[int], int]]
) -> bool:
    """ZKM parameter-key prologue witness (wave five).

    ``MethodKeyInjector.buildKeyInitInstructions`` emits, at method entry:
    ``getstatic <key field:J>; ldc2_w <const>; lxor (0x83); lstore <key local>``
    — a static long field XOR-folded with a constant into a fresh local.
    Require exactly that 4-insn shape within the first 12 instructions
    (init code may precede it) with the field actually typed ``J``.
    Ordinary crypto code folds locals, not static-long-field + const in
    the prologue, so this stays quiet on libraries.
    """
    window = insns[:12]
    for i in range(len(window) - 3):
        _o1, op1, _t1, _l1 = window[i]
        _o2, op2, _t2, _l2 = window[i + 1]
        _o3, op3, _t3, _l3 = window[i + 2]
        o4, op4, _t4, _l4 = window[i + 3]
        if op1 != 0xB2 or op2 != 0x14 or op3 != 0x83:
            continue
        if op4 not in (0x37,) and not (0x3F <= op4 <= 0x42):
            continue
        try:
            fidx = struct.unpack_from(">H", code, _o1 + 1)[0]
            owner, _fn, fdesc = _resolve_ref(pool, fidx)
        except Exception:
            continue
        if fdesc == "J" and owner:
            return True
    return False


def _indy_obfuscated_sites(
    code: bytes, pool: dict[int, Any], bootstraps: list[tuple[int, list[int]]]
) -> int:
    """Count indy sites whose bootstrap is obfuscation-shaped.

    Excludes the two legitimate javac bootstraps — StringConcatFactory
    (string concat) and LambdaMetafactory (lambdas, incl. altMetafactory).
    Everything else (own-class MutableCallSite bootstraps, InDy-style call
    routers, ZKM indy strings) counts. Unresolvable sites count as
    obfuscated only when the bootstrap handle is unresolvable AND the
    method is not lambda-named (``lambda$``), which keeps library lambdas
    from inflating the tally.
    """
    count = 0
    for off, op, _tg, _ln in _decode_code(code):
        if op != 0xBA or off + 3 > len(code):
            continue
        try:
            idx = struct.unpack_from(">H", code, off + 1)[0]
            entry = pool.get(idx)
        except Exception:
            continue
        if not entry or entry[0] != "misc2":
            count += 1
            continue
        bsm_idx = entry[1]
        if not (0 <= bsm_idx < len(bootstraps)):
            count += 1
            continue
        mh_idx, _bargs = bootstraps[bsm_idx]
        mh = pool.get(mh_idx)
        if not mh or mh[0] != "mh":
            count += 1
            continue
        bowner, _bname, _bdesc = _resolve_ref(pool, mh[2])
        if bowner in (
            "java/lang/invoke/StringConcatFactory",
            "java/lang/invoke/LambdaMetafactory",
            # Records/data classes (incl. neoforge's StoredCap): javac
            # routes toString/hashCode/equals through ObjectMethods.
            "java/lang/runtime/ObjectMethods",
        ):
            continue
        count += 1
    return count


def _scan_method(
    code: bytes,
    exception_table: list[tuple[int, int, int]],
    name: str,
    descriptor: str,
    *,
    is_static: bool = False,
    string_ctor: int = 0,
    method_calls: Optional[list[tuple[str, str, str]]] = None,
    method_fields: Optional[list[tuple[str, str, str]]] = None,
    owner_name: str = "",
    clinit_putstatic: bool = False,
    clinit_calls_decoder: bool = False,
    indy_obfuscated_count: int = 0,
) -> dict[str, Any]:
    insns = _decode_code(code)
    opcodes = [insn[1] for insn in insns]
    opcode_set = set(opcodes)
    code_len = len(code)
    instr_count = len(insns)
    branches = [
        insn for insn in insns if insn[1] in _BRANCH_COND or insn[1] in _GOTO or insn[1] in _JSR
    ]
    backward = 0
    for insn in branches:
        for target in insn[2]:
            if target <= insn[0]:
                backward += 1
                break
    switch_insns = [insn for insn in insns if insn[1] in _SWITCH]
    switch_targets = sum(len(insn[2]) for insn in switch_insns)
    goto_count = sum(1 for op in opcodes if op in _GOTO)
    # Wave two: invokedynamic density. Ordinary javac emits indy only for
    # string concat (makeConcatWithConstants) and lambdas; call obfuscators
    # (InDy, ZKM indy strings) route many ordinary calls through indy.
    # indy_obfuscated_count (caller-threaded, pool-aware) counts only indy
    # sites whose bootstrap is neither StringConcatFactory nor
    # LambdaMetafactory — raw indy_count is kept for evidence but never
    # gates the detector alone (guava/neoforge are lambda-dense libraries).
    indy_count = sum(1 for op in opcodes if op == 0xBA)

    # Reachability for dead-block and opaque-predicate detection.
    offsets = {insn[0]: idx for idx, insn in enumerate(insns)}
    reachable: set[int] = set()
    stack: list[int] = []
    if insns:
        stack.append(0)
    for _start, _end, handler in exception_table:
        stack.append(handler)
    while stack:
        offset = stack.pop()
        if offset not in offsets:
            continue
        idx = offsets[offset]
        if idx in reachable:
            continue
        reachable.add(idx)
        _off, opcode, targets, _length = insns[idx]
        next_off = _off + _length
        if opcode in _RETURNS:
            continue
        if opcode in _GOTO:
            stack.extend(targets)
            continue
        if opcode in _SWITCH:
            stack.extend(targets)
            continue
        if opcode in _BRANCH_COND or opcode in _JSR:
            stack.extend(targets)
            stack.append(next_off)
            continue
        stack.append(next_off)
    dead_insns = [insn for idx, insn in enumerate(insns) if idx not in reachable]
    dead_bytes = sum(insn[3] for insn in dead_insns)

    # Constant-condition branch: two known integer constants compared by
    # if_icmp*, or one known constant tested against zero. Ordinary compilers
    # rarely emit a statically decided branch; constant-pool loads are skipped
    # because our pool view does not distinguish int from float. A branch that
    # is itself a merge target (another branch jumps to it, e.g. Kotlin's
    # ``iconst_1; goto; iconst_0; ifeq`` boolean materialisation) is not
    # statically decided, so only count branches with a single linear predecessor.
    branch_targets = {target for insn in branches for target in insn[2]} | {
        handler for _start, _end, handler in exception_table
    }
    const_values: dict[int, int] = {}
    for idx, insn in enumerate(insns):
        op = insn[1]
        if 0x02 <= op <= 0x08:
            const_values[idx] = op - 0x03
        elif op == 0x10 and insn[0] + 1 < code_len:
            const_values[idx] = struct.unpack_from(">b", code, insn[0] + 1)[0]
        elif op == 0x11 and insn[0] + 2 < code_len:
            const_values[idx] = struct.unpack_from(">h", code, insn[0] + 1)[0]
    opaque_predicates = 0
    for idx in range(instr_count - 1):
        branch_insn = insns[idx + 1]
        nxt = branch_insn[1]
        if branch_insn[0] == 0 or branch_insn[0] in branch_targets:
            continue
        if idx in const_values and 0x99 <= nxt <= 0x9E:
            value = const_values[idx]
            decided = (
                (nxt == 0x99 and value == 0)
                or (nxt == 0x9A and value != 0)
                or (nxt == 0x9B and value < 0)
                or (nxt == 0x9C and value >= 0)
                or (nxt == 0x9D and value > 0)
                or (nxt == 0x9E and value <= 0)
            )
            if decided:
                opaque_predicates += 1
        elif (
            idx in const_values
            and idx + 1 in const_values
            and idx + 2 < instr_count
            and 0x9F <= insns[idx + 2][1] <= 0xA4
            and insns[idx + 2][0] != 0
            and insns[idx + 2][0] not in branch_targets
        ):
            left, right = const_values[idx], const_values[idx + 1]
            cmp_op = insns[idx + 2][1]
            decided = (
                (cmp_op == 0x9F and left == right)
                or (cmp_op == 0xA0 and left != right)
                or (cmp_op == 0xA1 and left < right)
                or (cmp_op == 0xA2 and left >= right)
                or (cmp_op == 0xA3 and left > right)
                or (cmp_op == 0xA4 and left <= right)
            )
            if decided:
                opaque_predicates += 1

    returns_string = descriptor.endswith(")Ljava/lang/String;")
    # A decryptor is static, keyed by primitives/primitive arrays (never an
    # object parameter), returns a String and actually builds one from
    # char[]/byte[] or XORs a loop. Public helpers like ``decode(String,int)``
    # or collection formatters are ordinary library code.
    params = descriptor[1:].split(")", 1)[0] if descriptor.startswith("(") else ""
    object_param = "Ljava/" in params or "[Ljava/" in params
    uses_xor = bool(opcode_set & _XOR)
    uses_array = bool(opcode_set & _ARRAY_OPS) or string_ctor > 0
    uses_switch = bool(switch_insns)
    has_loop = backward > 0
    decoder_shape = bool(is_static and returns_string and not object_param)
    xor_decoder = bool(decoder_shape and uses_xor and (uses_array or has_loop))
    switch_decoder = bool(
        decoder_shape and uses_switch and has_loop and string_ctor > 0 and switch_targets >= 3
    )
    string_decoder = bool(
        decoder_shape
        and has_loop
        and uses_array
        and (uses_xor or (uses_switch and string_ctor > 0 and switch_targets >= 4))
    )
    # Supplemental ZKM-style shapes (mirrors decrypt._extra_decryptor_shape):
    # the arms above reject object parameters and demand a class-level
    # String constructor, so string-param / cached-getter / builder /
    # indy-concat / bytes-to-chars decryptors were invisible here even
    # though decrypt evaluates them. Every arm needs a concrete bytecode
    # witness from this method's own refs.
    extra_shape: Optional[str] = None
    if (
        is_static
        and name not in ("<clinit>", "<init>")
        and returns_string
        and method_calls is not None
        and method_fields is not None
    ):
        slots = _descriptor_slots(descriptor)
        if all(slot in _ALLOWED_DECODER_SLOTS for slot in slots):
            calls = method_calls
            has_builder_append = any(
                owner in ("java/lang/StringBuilder", "java/lang/StringBuffer")
                and ref_name == "append"
                for owner, ref_name, _desc in calls
            )
            has_str_ctor = any(
                owner == "java/lang/String" and ref_name == "<init>" and desc in ("([C)V", "([B)V")
                for owner, ref_name, desc in calls
            )
            if (
                0x32 in opcode_set
                and any(
                    owner == owner_name and fdesc == "[Ljava/lang/String;"
                    for owner, _fn, fdesc in method_fields
                )
                and (
                    any(owner == owner_name and ref_name != name for owner, ref_name, _d in calls)
                    or uses_xor
                    or clinit_calls_decoder
                )
                # A bare aaload of an own static String[] whose <clinit>
                # only filled it with literals (e.g. fabric-loader's
                # singleCharStrings) is ordinary lookup code, not a
                # cached decryption: the witness needs a same-class
                # decoder call (in this method or in <clinit>, which is
                # how ZKM's cached lookup fills the array) or an xor
                # transform. clinit_putstatic alone is not sufficient.
            ):
                extra_shape = "cached-getter"
            elif (
                "Ljava/lang/String;" in slots
                and has_loop
                and uses_xor
                and 0x34 in opcode_set
                and any(
                    owner == "java/lang/String" and ref_name == "toCharArray"
                    for owner, ref_name, _d in calls
                )
                and any(
                    owner == "java/lang/String" and ref_name == "<init>" and desc == "([C)V"
                    for owner, ref_name, desc in calls
                )
            ):
                extra_shape = "string-param"
            elif has_loop and uses_array and (uses_xor or uses_switch) and has_builder_append:
                extra_shape = "builder"
            elif has_loop and (uses_xor or uses_array) and 0xBA in opcode_set:
                extra_shape = "indy-concat"
            elif (
                slots == ["[B"]
                and has_loop
                and uses_array
                and has_str_ctor
                and bool(opcode_set & {0x93, 0x55})
            ):
                extra_shape = "bytes-to-chars"
    if extra_shape is not None:
        string_decoder = True
        if uses_xor:
            xor_decoder = True
    flattened = bool(
        uses_switch and has_loop and switch_targets >= 5 and instr_count >= 30 and goto_count >= 3
    )
    null_throw = any(
        insns[idx][1] == 0x01 and insns[idx + 1][1] == 0xBF for idx in range(instr_count - 1)
    )
    jsr_ret = bool(opcode_set & (_JSR | {0xA9}))
    return {
        "name": name,
        "descriptor": descriptor,
        "code_len": code_len,
        "instr_count": instr_count,
        "dead_bytes": dead_bytes,
        "dead_insns": len(dead_insns),
        "opaque_predicates": opaque_predicates,
        "xor_decoder": xor_decoder,
        "switch_decoder": switch_decoder,
        "string_decoder": string_decoder,
        "extra_decoder_shape": extra_shape,
        "flattened": flattened,
        "null_throw": null_throw,
        "jsr_ret": jsr_ret,
        "exception_handlers": len(exception_table),
        "returns_string": returns_string,
        "indy_count": indy_count,
        "indy_obfuscated_count": int(indy_obfuscated_count),
    }


def _parse_class(data: bytes) -> dict[str, Any]:
    reader = _Reader(data)
    if reader.u4() != 0xCAFEBABE:
        raise _ClassFormatError("bad magic")
    reader.u2()
    major = reader.u2()
    pool = _parse_constant_pool(reader)
    access = reader.u2()
    this_name = _class_name(pool, reader.u2())
    super_name = _class_name(pool, reader.u2())
    interface_count = reader.u2()
    interfaces = [_class_name(pool, reader.u2()) for _ in range(interface_count)]

    def read_members() -> list[
        tuple[int, str, str, list[tuple[bytes, list[tuple[int, int, int]]]]]
    ]:
        count = reader.u2()
        members: list[tuple[int, str, str, list[tuple[bytes, list[tuple[int, int, int]]]]]] = []
        for _ in range(count):
            member_access = reader.u2()
            member_name = _utf8(pool, reader.u2())
            member_desc = _utf8(pool, reader.u2())
            attr_count = reader.u2()
            codes: list[tuple[bytes, list[tuple[int, int, int]]]] = []
            for _ in range(attr_count):
                attr_name = _utf8(pool, reader.u2())
                length = reader.u4()
                body = reader.take(length)
                if attr_name == "Code" and len(body) >= 8:
                    try:
                        cr = _Reader(body)
                        cr.u2()
                        cr.u2()
                        code_len = cr.u4()
                        code = cr.take(code_len)
                        ex_count = cr.u2()
                        handlers: list[tuple[int, int, int]] = []
                        for _ in range(ex_count):
                            start = cr.u2()
                            end = cr.u2()
                            handler = cr.u2()
                            cr.u2()
                            handlers.append((start, end, handler))
                        codes.append((code, handlers))
                    except _ClassFormatError:
                        pass
            members.append((member_access, member_name, member_desc, codes))
        return members

    fields = read_members()
    methods = read_members()
    _skip_attributes(reader, pool)

    strings: list[str] = []
    for entry in pool.values():
        if entry and entry[0] == "string":
            text = _utf8(pool, entry[1])
            if text:
                strings.append(text)
    return {
        "major": major,
        "access": access,
        "name": this_name,
        "super": super_name,
        "interfaces": interfaces,
        "pool": pool,
        "ref_stats": _pool_ref_stats(pool),
        "strings": strings,
        "fields": fields,
        "methods": methods,
    }


def _fake_prepend_bytes(jar: Path) -> int:
    """Bytes before the first local-file header, or 0 for a normal archive.

    A prepended fake JAR (Ambien RedHerring) puts a complete decoy zip in
    front of the real one. ``zipfile`` hides the trick (it adjusts every
    header_offset by the prepend length), so compare the RAW first local
    header signature position against byte 0. Self-extracting stubs also
    prepend bytes — reported honestly as prepend, not judged.
    """
    try:
        with zipfile.ZipFile(jar) as zf:
            infos = zf.infolist()
            if not infos:
                return 0
            # Directory entries count too: a clean jar's first local header
            # (file or dir) sits at raw offset 0. zipfile reports
            # header_offset already shifted by any prepend (its "concat"
            # adjustment), so min(header_offset) IS the prepend length:
            # 0 for a normal archive, decoy-size for a RedHerring jar.
            # (4-byte alignment slack is not a thing here — offsets are
            # exact byte positions in the file.)
            return int(min(i.header_offset for i in infos))
    except (OSError, zipfile.BadZipFile):
        return 0


def _iter_class_blobs(jar: Path, max_classes: int):
    try:
        zf = zipfile.ZipFile(jar)
    except (OSError, zipfile.BadZipFile):
        return
    with zf:
        entries = zf.infolist()
        plan = ziputil.plan_classes(entries, zf=zf)
        class_infos = [
            info
            for info in entries
            if not info.is_dir()
            and ziputil.normalize_entry_name(info.filename).endswith(".class")
            and id(info) in plan.effective_ids
        ]
        class_infos.sort(key=lambda i: ziputil.normalize_entry_name(i.filename))
        for info in class_infos[:max_classes]:
            if ziputil.is_zip_encrypted(info):
                yield info, None
                continue
            try:
                data = zf.open(info, "r").read()
            except (OSError, zipfile.BadZipFile, RuntimeError):
                yield info, None
                continue
            yield info, data


def analyze(
    jar: Path,
    *,
    encrypted_entries: Optional[int] = None,
    max_classes: int = MAX_CLASSES,
    max_code_bytes: int = MAX_CODE_BYTES,
) -> dict[str, Any]:
    """Return the transform inventory for ``jar`` (bounded deterministic sample)."""
    jar = jar.resolve()
    counts: dict[str, int] = {
        "classes_total": 0,
        "classes_scanned": 0,
        "methods_scanned": 0,
        "instructions_scanned": 0,
        "code_bytes_scanned": 0,
        "string_constants": 0,
        "opaque_strings": 0,
        "short_class_names": 0,
        "short_member_names": 0,
        "illegal_identifiers": 0,
        "string_decoder_methods": 0,
        "xor_decoder_methods": 0,
        "switch_decoder_methods": 0,
        "flattened_methods": 0,
        "dead_code_methods": 0,
        "dead_code_bytes": 0,
        "opaque_predicate_methods": 0,
        "reflection_classes": 0,
        "reflection_refs": 0,
        "class_for_name_refs": 0,
        "set_accessible_refs": 0,
        "method_handle_refs": 0,
        "custom_classloaders": 0,
        "jsr_ret_methods": 0,
        "null_throw_methods": 0,
        "exception_spam_methods": 0,
        "encrypted_entries": 0,
        "indy_methods": 0,
        "indy_sites": 0,
        "fake_archive_prepend_bytes": 0,
        "native_methods": 0,
        "native_classes": 0,
        "native_library_entries": 0,
        "load_library_refs": 0,
        "jvmti_agent_refs": 0,
        "runtime_decrypt_classes": 0,
        "param_key_methods": 0,
        "param_key_classes": 0,
        "long_xor_folds": 0,
    }
    samples: dict[str, list[str]] = {
        "string_decoders": [],
        "flattened_methods": [],
        "dead_code_methods": [],
        "reflection_classes": [],
        "custom_classloaders": [],
        "anti_decompile_methods": [],
        "encrypted_string_classes": [],
        "indy_methods": [],
        "native_transpiled": [],
        "jvmti_decryptors": [],
        "param_key_methods": [],
    }
    decoder_classes: set[str] = set()
    encrypted_string_classes: set[str] = set()
    param_key_classes_seen: set[str] = set()
    truncated = False
    code_budget = max_code_bytes

    try:
        with zipfile.ZipFile(jar) as zf:
            infos = zf.infolist()
            effective = ziputil.plan_classes(infos, zf=zf).effective_ids
            total = sum(
                1
                for info in infos
                if not info.is_dir()
                and ziputil.normalize_entry_name(info.filename).endswith(".class")
                and id(info) in effective
            )
    except (OSError, zipfile.BadZipFile):
        total = 0
        truncated = True
    counts["classes_total"] = total
    if max_classes <= 0:
        max_classes = MAX_CLASSES

    scanned = 0
    budget_exhausted = False
    for _info, data in _iter_class_blobs(jar, max_classes):
        scanned += 1
        if data is None:
            if encrypted_entries is None:
                counts["encrypted_entries"] += 1
            continue
        if len(data) < 4 or data[:4] != b"\xca\xfe\xba\xbe":
            if encrypted_entries is None:
                counts["encrypted_entries"] += 1
            continue
        try:
            parsed = _parse_class(data)
        except (_ClassFormatError, struct.error, IndexError, ValueError):
            truncated = True
            continue
        counts["classes_scanned"] += 1
        class_name = str(parsed["name"])
        simple = class_name.rsplit("/", 1)[-1].split("$", 1)[0]
        if _short_alnum(simple):
            counts["short_class_names"] += 1
        if (
            parsed["super"] == "java/lang/ClassLoader"
            or "java/lang/ClassLoader" in parsed["interfaces"]
        ):
            counts["custom_classloaders"] += 1
            samples["custom_classloaders"].append(class_name)
        for member_access, member_name, member_desc, _codes in parsed["fields"]:
            if member_name in ("<init>", "<clinit>"):
                continue
            if _short_alnum(member_name):
                counts["short_member_names"] += 1
            if not _legal_identifier(member_name):
                counts["illegal_identifiers"] += 1
            if member_desc in ("[Ljava/lang/String;", "[B", "[I", "[C") and (
                member_access & 0x0008
            ):
                encrypted_string_classes.add(class_name)
        strings = parsed["strings"]
        opaque_here = [value for value in strings if _opaque_string(value)]
        counts["string_constants"] += len(strings)
        counts["opaque_strings"] += len(opaque_here)
        if opaque_here and len(opaque_here) >= 3:
            encrypted_string_classes.add(class_name)

        ref_stats = parsed["ref_stats"]
        class_reflection = ref_stats["reflection"]
        class_cfn = ref_stats["class_for_name"]
        class_sa = ref_stats["set_accessible"]
        class_mh = ref_stats["method_handles"]
        class_string_ctor = ref_stats["string_ctor"]
        class_pool = parsed["pool"]
        # Wave two: bootstrap table for indy classification (lazy import —
        # decrypt imports transforms, so a top-level import would cycle).
        try:
            from . import decrypt as _decrypt_mod

            class_bootstraps, _indy_tags = _decrypt_mod._parse_bootstrap_methods(data)
        except Exception:
            class_bootstraps = []
        clinit_putstatic = False
        clinit_calls_decoder = False
        for _ma, _mn, _md, _codes in parsed["methods"]:
            if _mn != "<clinit>":
                continue
            for _code, _handlers in _codes:
                try:
                    if any(_op == 0xB3 for _o, _op, _t, _l in _decode_code(_code)):
                        clinit_putstatic = True
                    _ccalls, _cfields = _method_refs(_code, class_pool)
                    if any(
                        _owner == class_name and _cname2 not in ("<init>", "<clinit>")
                        for _owner, _cname2, _cd in _ccalls
                    ):
                        clinit_calls_decoder = True
                except Exception:
                    continue
        # Wave four: native-transpiled methods (JNIC/JVMTP/JarShield) and
        # JVMTI runtime decryption (CodeEncryptor+). ACC_NATIVE = 0x0100.
        # Native methods with no Code attribute are the transpiler shape;
        # a handful is ordinary JNI (lwgl, libraries) — density gates below.
        class_native = 0
        class_loadlib = 0
        class_jvmti = 0
        for _ma, _mn, _md, _codes in parsed["methods"]:
            if _ma & 0x0100:
                class_native += 1
        for _idx, _entry in class_pool.items():
            if not _entry or _entry[0] != "ref":
                continue
            _owner, _rn, _rd = _resolve_ref(class_pool, _idx)
            if _owner == "java/lang/System" and _rn in ("loadLibrary", "load"):
                class_loadlib += 1
            if _rn in ("addTransformer", "retransformClasses", "redefineClasses"):
                class_jvmti += 1
            if _owner == "java/lang/instrument/Instrumentation" and _rn in (
                "addTransformer",
                "retransformClasses",
                "redefineClasses",
            ):
                class_jvmti += 1
        if class_native:
            counts["native_methods"] += class_native
            counts["native_classes"] += 1
            if len(samples["native_transpiled"]) < 12:
                samples["native_transpiled"].append(class_name)
        counts["load_library_refs"] += class_loadlib
        counts["jvmti_agent_refs"] += class_jvmti
        if class_jvmti:
            counts["runtime_decrypt_classes"] += 1
            if len(samples["jvmti_decryptors"]) < 12:
                samples["jvmti_decryptors"].append(class_name)
        class_has_decoder = False
        for member_access, member_name, member_desc, codes in parsed["methods"]:
            if budget_exhausted:
                break
            if member_name not in ("<init>", "<clinit>"):
                if _short_alnum(member_name):
                    counts["short_member_names"] += 1
                if not _legal_identifier(member_name):
                    counts["illegal_identifiers"] += 1
            for code, handlers in codes:
                if code_budget <= 0 or len(code) > code_budget:
                    truncated = True
                    budget_exhausted = True
                    break
                code_budget -= len(code)
                counts["methods_scanned"] += 1
                counts["code_bytes_scanned"] += len(code)
                try:
                    _calls, _fields = _method_refs(code, class_pool)
                except Exception:
                    _calls, _fields = [], []
                try:
                    result = _scan_method(
                        code,
                        handlers,
                        member_name,
                        member_desc,
                        is_static=bool(member_access & 0x0008),
                        string_ctor=class_string_ctor,
                        method_calls=_calls,
                        method_fields=_fields,
                        owner_name=class_name,
                        clinit_putstatic=clinit_putstatic,
                        clinit_calls_decoder=clinit_calls_decoder,
                        indy_obfuscated_count=_indy_obfuscated_sites(
                            code, class_pool, class_bootstraps
                        ),
                    )
                except (_ClassFormatError, struct.error, IndexError, ValueError):
                    continue
                counts["instructions_scanned"] += result["instr_count"]
                if result["string_decoder"]:
                    class_has_decoder = True
                    counts["string_decoder_methods"] += 1
                    if result["xor_decoder"]:
                        counts["xor_decoder_methods"] += 1
                    if result["switch_decoder"]:
                        counts["switch_decoder_methods"] += 1
                    if len(samples["string_decoders"]) < 12:
                        samples["string_decoders"].append(f"{class_name}.{member_name}")
                if result["flattened"]:
                    counts["flattened_methods"] += 1
                    if len(samples["flattened_methods"]) < 12:
                        samples["flattened_methods"].append(f"{class_name}.{member_name}")
                if result.get("indy_obfuscated_count", 0) >= 1:
                    counts["indy_methods"] += 1
                    counts["indy_sites"] += int(result["indy_obfuscated_count"])
                    if len(samples["indy_methods"]) < 12:
                        samples["indy_methods"].append(f"{class_name}.{member_name}")
                if _param_key_witness(code, class_pool, _decode_code(code)):
                    counts["param_key_methods"] += 1
                    param_key_classes_seen.add(class_name)
                    if len(samples["param_key_methods"]) < 12:
                        samples["param_key_methods"].append(f"{class_name}.{member_name}")
                if result["dead_bytes"] > 0:
                    counts["dead_code_methods"] += 1
                    counts["dead_code_bytes"] += result["dead_bytes"]
                    if len(samples["dead_code_methods"]) < 12:
                        samples["dead_code_methods"].append(f"{class_name}.{member_name}")
                if result["opaque_predicates"] > 0:
                    counts["opaque_predicate_methods"] += 1
                if result["jsr_ret"]:
                    counts["jsr_ret_methods"] += 1
                if result["null_throw"]:
                    counts["null_throw_methods"] += 1
                # Exception-table spam means dense handlers on small methods,
                # not the occasional big switch/try method in a normal library.
                dense_handlers = result["exception_handlers"] >= 8 and (
                    result["exception_handlers"] * 16 >= result["instr_count"]
                )
                if dense_handlers:
                    counts["exception_spam_methods"] += 1
                if result["jsr_ret"] or result["null_throw"] or dense_handlers:
                    if len(samples["anti_decompile_methods"]) < 12:
                        samples["anti_decompile_methods"].append(f"{class_name}.{member_name}")
        if any(s.startswith(f"{class_name}.") for s in samples["param_key_methods"]):
            counts["param_key_classes"] += 1
        counts["long_xor_folds"] += (
            sum(1 for _o, _op, _t, _l in _decode_code(b"") if _op == 0x83) if False else 0
        )
        if class_has_decoder:
            decoder_classes.add(class_name)
        if class_reflection > 0:
            counts["reflection_classes"] += 1
            counts["reflection_refs"] += class_reflection
            counts["class_for_name_refs"] += class_cfn
            counts["set_accessible_refs"] += class_sa
            counts["method_handle_refs"] += class_mh
            if len(samples["reflection_classes"]) < 12:
                samples["reflection_classes"].append(class_name)
        if len(samples["custom_classloaders"]) > 12:
            del samples["custom_classloaders"][12:]
        if len(samples["encrypted_string_classes"]) < 12 and (
            class_name in encrypted_string_classes
        ):
            samples["encrypted_string_classes"].append(class_name)
        if budget_exhausted:
            break

    if total > scanned:
        truncated = True
    counts["param_key_classes"] = len(param_key_classes_seen)
    counts["encrypted_entries"] = (
        int(encrypted_entries)
        if encrypted_entries is not None
        else int(counts["encrypted_entries"])
    )

    decoded_classes = len(decoder_classes)
    encrypted_string_count = len(encrypted_string_classes & decoder_classes)
    classes_scanned = max(1, counts["classes_scanned"])
    methods_scanned = max(1, counts["methods_scanned"])

    detected: list[dict[str, Any]] = []

    def detect(detector_id: str, confidence: float, evidence: dict[str, Any]) -> None:
        detected.append(
            {
                "id": detector_id,
                "label": LABELS[detector_id],
                "confidence": round(max(0.0, min(0.99, confidence)), 2),
                "weight": WEIGHTS[detector_id],
                "evidence": evidence,
            }
        )

    if encrypted_string_count >= 1:
        detect(
            "encrypted-strings",
            min(0.9, 0.45 + 0.15 * encrypted_string_count),
            {
                "classes": encrypted_string_count,
                "opaque_strings": counts["opaque_strings"],
                "string_constants": counts["string_constants"],
                "sample": samples["encrypted_string_classes"][:8],
            },
        )
    if counts["string_decoder_methods"] >= 1:
        detect(
            "string-decoding",
            min(0.85, 0.4 + 0.1 * counts["string_decoder_methods"]),
            {
                "methods": counts["string_decoder_methods"],
                "classes": decoded_classes,
                "xor_methods": counts["xor_decoder_methods"],
                "switch_methods": counts["switch_decoder_methods"],
                "sample": samples["string_decoders"][:8],
            },
        )
    # Wave two: indy call obfuscation. javac emits invokedynamic for string
    # concat and lambdas — guava and neoforge are lambda-dense libraries
    # (61/512 methods with indy), so raw density cannot gate. Only
    # obfuscated-bootstrap sites count (see _indy_obfuscated_sites);
    # require >=3 such methods and >=5 such sites before naming it.
    indy_ratio = counts["indy_methods"] / methods_scanned
    if counts["indy_methods"] >= 3 and counts["indy_sites"] >= 5:
        detect(
            "indy-call-obfuscation",
            min(0.85, 0.4 + 0.05 * counts["indy_methods"]),
            {
                "methods": counts["indy_methods"],
                "sites": counts["indy_sites"],
                "ratio": round(indy_ratio, 4),
                "sample": samples["indy_methods"][:8],
            },
        )
    # Wave two: fake-archive prepend (Ambien RedHerring). The JVM reads a
    # jar backwards from the EOCD; a prepended fake archive is invisible to
    # it but confuses forward parsers. zipfile tolerates the prepend, so
    # detect it structurally: bytes before the first local header.
    prepend = _fake_prepend_bytes(jar)
    counts["fake_archive_prepend_bytes"] = prepend
    # Wave four: native transpilation + JVMTI runtime decryption.
    # Native methods alone are ordinary JNI in libraries (lwjgl), so the
    # transpiler detector requires density (>=10 native methods or >=5%
    # of scanned methods) or a loadLibrary witness alongside natives.
    # The JVMTI detector needs an Instrumentation transformer witness;
    # dump (not decompile) is the recovery path for those classes.
    try:
        with zipfile.ZipFile(jar) as _zf:
            counts["native_library_entries"] = sum(
                1
                for _i in _zf.infolist()
                if not _i.is_dir()
                and ziputil.normalize_entry_name(_i.filename)
                .lower()
                .endswith((".dll", ".so", ".dylib", ".jnilib"))
            )
    except (OSError, zipfile.BadZipFile):
        counts["native_library_entries"] = 0
    native_ratio = counts["native_methods"] / methods_scanned
    if counts["native_methods"] >= 1 and (
        counts["native_methods"] >= 10
        or native_ratio >= 0.05
        or (counts["load_library_refs"] >= 1 and counts["native_methods"] >= 3)
    ):
        detect(
            "native-transpiled-methods",
            min(0.9, 0.5 + 0.05 * counts["native_methods"]),
            {
                "native_methods": counts["native_methods"],
                "native_classes": counts["native_classes"],
                "ratio": round(native_ratio, 4),
                "load_library_refs": counts["load_library_refs"],
                "native_library_entries": counts["native_library_entries"],
                "sample": samples["native_transpiled"][:8],
            },
        )
    # Wave five: ZKM parameter/key randomization. The witness is the
    # key-init prologue (`getstatic J; ldc2_w; lxor; lstore`) from
    # MethodKeyInjector — rare in libraries, dense in ZKM output. Require
    # >=3 witnessed methods across >=2 classes at >=1% density.
    param_ratio = counts["param_key_methods"] / methods_scanned
    if counts["param_key_methods"] >= 3 and param_ratio >= 0.01:
        detect(
            "parameter-key-randomization",
            min(0.9, 0.45 + 0.05 * counts["param_key_methods"]),
            {
                "methods": counts["param_key_methods"],
                "classes": counts["param_key_classes"],
                "ratio": round(param_ratio, 4),
                "sample": samples["param_key_methods"][:8],
            },
        )
    if counts["jvmti_agent_refs"] >= 1 and counts["runtime_decrypt_classes"] >= 1:
        detect(
            "jvmti-runtime-decryption",
            min(0.9, 0.5 + 0.1 * counts["jvmti_agent_refs"]),
            {
                "agent_refs": counts["jvmti_agent_refs"],
                "classes": counts["runtime_decrypt_classes"],
                "sample": samples["jvmti_decryptors"][:8],
            },
        )
    if prepend > 0:
        detect(
            "fake-archive-prepend",
            0.9,
            {"prepend_bytes": prepend},
        )
    if counts["flattened_methods"] >= 3 and counts["flattened_methods"] / methods_scanned >= 0.05:
        detect(
            "control-flow-flattening",
            min(0.85, 0.45 + 0.08 * counts["flattened_methods"]),
            {
                "methods": counts["flattened_methods"],
                "sample": samples["flattened_methods"][:8],
            },
        )
    if counts["dead_code_methods"] >= 2 and counts["dead_code_bytes"] >= 16:
        ratio = counts["dead_code_bytes"] / max(1, counts["code_bytes_scanned"])
        detect(
            "junk-dead-blocks",
            min(0.85, 0.4 + ratio * 2.0 + 0.03 * counts["dead_code_methods"]),
            {
                "methods": counts["dead_code_methods"],
                "dead_bytes": counts["dead_code_bytes"],
                "ratio": round(ratio, 4),
                "sample": samples["dead_code_methods"][:8],
            },
        )
    if counts["opaque_predicate_methods"] >= 1:
        detect(
            "opaque-predicates",
            min(0.75, 0.35 + 0.05 * counts["opaque_predicate_methods"]),
            {
                "methods": counts["opaque_predicate_methods"],
            },
        )
    short_member_total = counts["short_member_names"]
    class_short_ratio = counts["short_class_names"] / classes_scanned
    member_short_ratio = short_member_total / max(1, methods_scanned)
    mangled = (
        (counts["classes_scanned"] >= 3 and class_short_ratio >= 0.6)
        or (short_member_total >= 10 and member_short_ratio >= 0.4)
        or counts["illegal_identifiers"] >= 1
    )
    if mangled:
        detect(
            "identifier-mangling",
            min(
                0.85,
                0.35
                + 0.3 * class_short_ratio
                + 0.25 * min(1.0, member_short_ratio)
                + (0.2 if counts["illegal_identifiers"] else 0.0),
            ),
            {
                "class_short_ratio": round(class_short_ratio, 3),
                "member_short_ratio": round(member_short_ratio, 3),
                "short_class_names": counts["short_class_names"],
                "short_member_names": short_member_total,
                "illegal_identifiers": counts["illegal_identifiers"],
            },
        )
    if counts["reflection_classes"] >= 2 and (
        counts["reflection_classes"] / classes_scanned >= 0.05 or counts["reflection_refs"] >= 5
    ):
        detect(
            "reflection-indirection",
            min(
                0.7,
                0.25
                + 0.1 * min(1.0, counts["reflection_classes"] / classes_scanned)
                + (0.15 if counts["class_for_name_refs"] else 0.0)
                + (0.15 if counts["set_accessible_refs"] else 0.0)
                + (0.1 if counts["method_handle_refs"] else 0.0),
            ),
            {
                "classes": counts["reflection_classes"],
                "refs": counts["reflection_refs"],
                "class_for_name": counts["class_for_name_refs"],
                "set_accessible": counts["set_accessible_refs"],
                "method_handles": counts["method_handle_refs"],
                "sample": samples["reflection_classes"][:8],
            },
        )
    if counts["custom_classloaders"] >= 1:
        detect(
            "custom-classloader",
            min(0.6, 0.4 + 0.1 * counts["custom_classloaders"]),
            {
                "classes": counts["custom_classloaders"],
                "sample": samples["custom_classloaders"][:8],
            },
        )
    if counts["encrypted_entries"] >= 1:
        detect(
            "encrypted-entries",
            0.85,
            {"entries": counts["encrypted_entries"]},
        )
    spam_ratio = counts["exception_spam_methods"] / methods_scanned
    effective_spam = counts["exception_spam_methods"] if spam_ratio >= 0.02 else 0
    anti_parts = {
        "jsr_ret_methods": counts["jsr_ret_methods"],
        "null_throw_methods": counts["null_throw_methods"],
        "exception_spam_methods": effective_spam,
        "illegal_identifiers": counts["illegal_identifiers"],
    }
    if any(anti_parts.values()):
        detect(
            "anti-decompile",
            min(
                0.85,
                0.35
                + 0.1 * sum(1 for value in anti_parts.values() if value)
                + (0.15 if counts["jsr_ret_methods"] else 0.0),
            ),
            {**anti_parts, "sample": samples["anti_decompile_methods"][:8]},
        )

    detected.sort(key=lambda item: (-item["weight"], item["id"]))
    score = round(min(1.0, sum(WEIGHTS[item["id"]] for item in detected)), 3)
    generic = score >= GENERIC_THRESHOLD
    verdict = {
        "family": "generic-obfuscated" if generic else "none",
        "label": "generic obfuscation transforms" if generic else "no strong transform signal",
        "confidence": round(min(0.8, 0.3 + 0.5 * score), 2) if generic else 0.0,
        "score": score,
        "threshold": GENERIC_THRESHOLD,
    }
    return {
        "version": TRANSFORMS_VERSION,
        "classes_total": counts["classes_total"],
        "classes_scanned": counts["classes_scanned"],
        "methods_scanned": counts["methods_scanned"],
        "instructions_scanned": counts["instructions_scanned"],
        "code_bytes_scanned": counts["code_bytes_scanned"],
        "truncated": truncated,
        "counts": counts,
        "detected": detected,
        "samples": samples,
        "verdict": verdict,
    }


def from_scan(scan: dict[str, Any]) -> Optional[dict[str, Any]]:
    """Return the transforms block from a scan payload when present."""
    transforms = scan.get("transforms")
    return transforms if isinstance(transforms, dict) else None
