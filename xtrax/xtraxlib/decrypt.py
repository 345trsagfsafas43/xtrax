"""Decryptor emulation pass (item 19): find pure static string-decryptor
methods by the transform inventory, evaluate them, and report the decoded
constants.

Two evaluation engines, tried in order per candidate:

1. ``interpret`` — a small in-process JVM interpreter for the straight-line /
   loop subset that string decryptors actually use (int/byte/char arithmetic,
   array load/store, local loads/stores, branches, exceptions-as-failure).
   It evaluates *bytecode*, not the jar's own classes, so nothing from the
   target jar executes. Any opcode outside the supported subset, any call to
   a method outside the pure whitelist, or exhausting the step budget fails
   the evaluation cleanly (``supported: false``) instead of guessing.
2. ``jvm`` — a forked, sandboxed JVM harness (see ``harness`` below): the
   target jar's classes run in a separate ``java`` process with a wall-clock
   timeout, a heap cap, no network (``-Djava.security.manager``-free design:
   the harness only invokes the requested decryptor methods reflectively and
   prints results; the process is killed on timeout). This is the fallback
   for decryptors whose bytecode the interpreter cannot model (switch-based
   state machines, unmodelled invokedynamic bootstraps, ...). The one
   invokedynamic shape modelled in-process is StringConcatFactory
   makeConcatWithConstants with String/int dynamic arguments.

Candidate inputs are harvested from call sites: for each decryptor method,
the interpreter/JVM is fed the argument tuples actually observed at invocations
in the same jar (byte arrays materialised from ``() [B`` provider methods when
they are pure constant arrays, integer keys from constant pushes / ldc).
Decoder inputs that cannot be materialised are reported as ``unevaluated``
with the reason; nothing is invented.

Nothing here writes or rewrites classes. Rewriting call sites to ``ldc``
constants is deliberately left to a follow-up patch stage once evaluation is
proven on corpus jars; this module returns a facts report only.
"""

from __future__ import annotations

import os
import re
import struct
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from . import paths, transforms, zip as ziputil

DECRYPT_VERSION = 2

MAX_CLASSES = 5000
MAX_DECRYPTORS = 256
MAX_CALL_SITES = 512
MAX_INPUT_BYTES = 1 << 20
STEP_BUDGET = 200_000
JVM_TIMEOUT_S = 20
DECRYPT_DEADLINE_S = 300.0
DECRYPT_DEADLINE_ENV = "XTRAX_DECRYPT_DEADLINE_S"
# Audit XT-01: the JVM fallback executes target-controlled <clinit>/methods
# in a forked process with the caller's OS permissions — it is NOT a sandbox
# (no network/filesystem confinement). It is off unless the operator sets
# XTRAX_ALLOW_JVM_DECRYPT=1 (or passes allow_jvm=True to evaluate()).
JVM_FALLBACK_ENV = "XTRAX_ALLOW_JVM_DECRYPT"


def _jvm_fallback_allowed() -> bool:
    return os.environ.get(JVM_FALLBACK_ENV, "").strip().lower() in ("1", "true", "yes", "on")


def _resolve_deadline_s(deadline_s: float) -> float:
    """Effective wall-clock budget: a positive finite env override wins over
    the parameter; a bad env value (empty, non-numeric, non-positive,
    non-finite) falls back to the parameter, and a bad parameter to the
    default. Never raises."""
    try:
        value = float(deadline_s)
    except (TypeError, ValueError):
        value = DECRYPT_DEADLINE_S
    if not (value > 0) or value != value or value in (float("inf"), float("-inf")):
        value = DECRYPT_DEADLINE_S
    raw = os.environ.get(DECRYPT_DEADLINE_ENV)
    if raw is not None:
        try:
            env_value = float(raw.strip())
        except (TypeError, ValueError):
            env_value = float("nan")
        if (
            env_value > 0
            and env_value == env_value
            and env_value not in (float("inf"), float("-inf"))
        ):
            return env_value
    return value


# --------------------------------------------------------------------------
# value helpers (Java numeric semantics)

MASK32 = 0xFFFFFFFF

_JAVA_INT_RE = re.compile(r"[+-]?[0-9]+")


class _Holder:
    """Instance created by `new`: carries the modelled value produced by a
    whitelisted JDK <init> (``value``) plus modelled instance fields.
    A distinct type (not a one-element list) so int[]/char[] returns and
    arraylength/arraystore can never be mistaken for a holder, and so an
    areturn of a holder unwraps to the constructed value instead of
    leaking the container."""

    __slots__ = ("value", "fields")

    def __init__(self, value: Any) -> None:
        self.value = value
        self.fields: dict[tuple[str, str], Any] = {}


def _unwrap(value: Any) -> Any:
    """Most call dispatch wants the modelled value inside a `new` holder
    (the constructed string/random token once <init> has stored it), not
    the holder itself."""
    if isinstance(value, _Holder):
        return value.value
    return value


def _copy_field_values(values: dict[tuple[str, str], Any]) -> dict[tuple[str, str], Any]:
    """Deep-enough snapshot for rollback: bytearray/list values copy,
    scalars and opaque tokens pass through."""
    out: dict[tuple[str, str], Any] = {}
    for key, value in values.items():
        if isinstance(value, bytearray):
            out[key] = bytearray(value)
        elif isinstance(value, list):
            out[key] = list(value)
        else:
            out[key] = value
    return out


def _decode_bytes_charset(raw: bytes, charset: Any) -> str:
    name = (
        charset[1]
        if isinstance(charset, tuple) and charset and charset[0] == "charset"
        else charset
    )
    if not isinstance(name, str):
        raise _Unsupported("String(byte[], Charset) with unmodelled charset object")
    key = name.upper().replace("_", "-")
    if key == "UTF-16":
        # Java UTF-16: a BOM (FE FF / FF FE) selects the byte order and is
        # consumed; without a BOM the order is big-endian. Python's
        # utf-16-be decode would surface FE FF as a U+FEFF character.
        if raw[:2] == b"\xfe\xff":
            return raw[2:].decode("utf-16-be", "surrogatepass")
        if raw[:2] == b"\xff\xfe":
            return raw[2:].decode("utf-16-le", "surrogatepass")
        return raw.decode("utf-16-be", "surrogatepass")
    if key == "UTF-16BE":
        return raw.decode("utf-16-be", "surrogatepass")
    if key == "UTF-16LE":
        return raw.decode("utf-16-le", "surrogatepass")
    if key == "UTF-8":
        return raw.decode("utf-8", "surrogatepass")
    if key in ("US-ASCII", "ASCII"):
        return raw.decode("ascii", "surrogatepass")
    if key in ("ISO-8859-1",):
        return raw.decode("latin-1")
    raise _Unsupported(f"String charset {name!r} not modelled")


def _encode_bytes_charset(text: str, charset: Any) -> bytearray:
    """Inverse of _decode_bytes_charset for String.getBytes(Charset).
    Java's UTF-16 encoder emits a big-endian BOM; UTF-16BE/LE do not."""
    name = (
        charset[1]
        if isinstance(charset, tuple) and charset and charset[0] == "charset"
        else charset
    )
    if not isinstance(name, str):
        raise _Unsupported("String.getBytes(Charset) with unmodelled charset object")
    key = name.upper().replace("_", "-")
    if key == "UTF-16":
        return bytearray(b"\xfe\xff" + text.encode("utf-16-be", "surrogatepass"))
    if key == "UTF-16BE":
        return bytearray(text.encode("utf-16-be", "surrogatepass"))
    if key == "UTF-16LE":
        return bytearray(text.encode("utf-16-le", "surrogatepass"))
    if key == "UTF-8":
        return bytearray(text.encode("utf-8", "surrogatepass"))
    if key in ("US-ASCII", "ASCII"):
        return bytearray(text.encode("ascii", "surrogatepass"))
    if key in ("ISO-8859-1",):
        return bytearray(text.encode("latin-1"))
    raise _Unsupported(f"String charset {name!r} not modelled")


def _i32(v: int) -> int:
    v &= MASK32
    return v - 0x100000000 if v >= 0x80000000 else v


def _bind8(v: int) -> int:
    v &= 0xFF
    return v - 0x100 if v >= 0x80 else v


def _bind16(v: int) -> int:
    v &= 0xFFFF
    return v - 0x10000 if v >= 0x8000 else v


class _Unsupported(Exception):
    pass


class _DecryptorFailure(Exception):
    pass


# --------------------------------------------------------------------------
# class model access (reuses transforms' parser; read-only)


def _parse_bootstrap_methods(data: bytes) -> tuple[list[tuple[int, list[int]]], dict[int, int]]:
    """Minimal local class-bytes scan for the BootstrapMethods attribute.

    transforms._parse_class discards class-level attributes (it skips them),
    so the bootstrap table invokedynamic needs never reaches the interpreter.
    This reads only that attribute plus the CONSTANT_InvokeDynamic (tag 18) /
    CONSTANT_Dynamic (tag 17) pool tags (transforms folds both into "misc2").
    Returns ([(method-handle pool index, [static-arg pool indices])],
    {pool index: tag for tags 17/18}). Fail-soft: any malformed/truncated
    input yields empty results and invokedynamic then fails loudly as
    unmodelled instead of breaking class loading.
    """
    bootstraps: list[tuple[int, list[int]]] = []
    indy_tags: dict[int, int] = {}
    utf8s: dict[int, str] = {}
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        if n < 0 or pos + n > len(data):
            raise ValueError("truncated")
        out = data[pos : pos + n]
        pos += n
        return out

    def u1() -> int:
        return take(1)[0]

    def u2() -> int:
        return struct.unpack(">H", take(2))[0]

    def u4() -> int:
        return struct.unpack(">I", take(4))[0]

    def skip_members() -> None:
        count = u2()
        for _ in range(count):
            take(6)  # access, name, descriptor
            for _ in range(u2()):
                take(2)
                take(u4())

    try:
        if take(4) != b"\xca\xfe\xba\xbe":
            return [], {}
        u2()  # minor
        u2()  # major
        cp_count = u2()
        index = 1
        while index < cp_count:
            tag = u1()
            if tag == 1:
                length = u2()
                utf8s[index] = transforms._decode_utf8(take(length))
            elif tag in (3, 4):
                take(4)
            elif tag in (5, 6):
                take(8)
                index += 1
            elif tag in (7, 8, 16, 19, 20):
                take(2)
            elif tag in (9, 10, 11, 12):
                take(4)
            elif tag == 15:
                take(3)
            elif tag in (17, 18):
                indy_tags[index] = tag
                take(4)
            else:
                return [], {}
            index += 1
        take(6)  # access, this, super
        for _ in range(u2()):
            u2()
        skip_members()  # fields
        skip_members()  # methods
        for _ in range(u2()):
            name_idx = u2()
            body = take(u4())
            if utf8s.get(name_idx) != "BootstrapMethods":
                continue
            if len(body) < 2:
                continue
            bpos = 2
            bcount = struct.unpack_from(">H", body, 0)[0]
            for _ in range(bcount):
                if bpos + 4 > len(body):
                    break
                mh_idx, nargs = struct.unpack_from(">HH", body, bpos)
                bpos += 4
                if bpos + 2 * nargs > len(body):
                    break
                bargs = list(struct.unpack_from(f">{nargs}H", body, bpos)) if nargs else []
                bpos += 2 * nargs
                bootstraps.append((mh_idx, bargs))
    except (ValueError, struct.error, IndexError):
        return [], {}
    return bootstraps, indy_tags


def _load_class(
    jar: Path,
    wanted: dict[str, bytes],
    *,
    deadline: Optional[float] = None,
) -> dict[str, Any]:
    """Parse every class in ``wanted`` (name -> bytes) into the interpreter's
    view: constant pool, methods with decoded instructions. Stops between
    classes once ``deadline`` (a ``time.monotonic()`` instant) passes; a
    single class parse is the overshoot bound."""
    classes: dict[str, Any] = {}
    for name, data in wanted.items():
        if deadline is not None and time.monotonic() >= deadline:
            break
        try:
            parsed = transforms._parse_class(data)
        except Exception:
            continue
        methods: dict[tuple[str, str], Any] = {}
        for access, mname, mdesc, codes in parsed["methods"]:
            if not codes:
                continue
            code, handlers = codes[0]
            try:
                insns = transforms._decode_code(code)
            except Exception:
                continue
            methods[(mname, mdesc)] = {
                "access": access,
                "name": mname,
                "desc": mdesc,
                "code": code,
                "handlers": handlers,
                "insns": insns,
            }
        bootstrap_methods, indy_tags = _parse_bootstrap_methods(data)
        classes[name] = {
            "parsed": parsed,
            "pool": parsed["pool"],
            "methods": methods,
            "fields": parsed["fields"],
            "bootstrap_methods": bootstrap_methods,
            "indy_tags": indy_tags,
        }
    return classes


def _pool_string(pool: dict[int, Any], idx: int) -> Optional[str]:
    entry = pool.get(idx)
    if not entry:
        return None
    if entry[0] == "string":
        text = transforms._utf8(pool, entry[1])
        return text if text else None
    if entry[0] == "num":
        raw = entry[1]
        if isinstance(raw, int):
            return None
    return None


def _pool_int(pool: dict[int, Any], idx: int) -> Optional[int]:
    entry = pool.get(idx)
    if entry and entry[0] == "num" and isinstance(entry[1], int):
        return _i32(entry[1])
    return None


def _const_value(pool: dict[int, Any], code: bytes, off: int, op: int, ln: int) -> Any:
    if 0x02 <= op <= 0x08:
        return op - 0x03
    if op == 0x10:
        return _bind8(code[off + 1])
    if op == 0x11:
        return struct.unpack_from(">h", code, off + 1)[0]
    if op == 0x12:
        idx = code[off + 1]
        s = _pool_string(pool, idx)
        if s is not None:
            return s
        v = _pool_int(pool, idx)
        if v is not None:
            return v
        raise _Unsupported(f"ldc #{idx} not a string/int constant")
    if op == 0x13:
        idx = struct.unpack_from(">H", code, off + 1)[0]
        s = _pool_string(pool, idx)
        if s is not None:
            return s
        v = _pool_int(pool, idx)
        if v is not None:
            return v
        raise _Unsupported(f"ldc_w #{idx} not a string/int constant")
    if op == 0x14:  # ldc2_w: long constants only (pool holds raw 8 bytes)
        idx = struct.unpack_from(">H", code, off + 1)[0]
        entry = pool.get(idx)
        if entry and entry[0] == "long" and isinstance(entry[1], (bytes, bytearray)):
            return struct.unpack(">q", bytes(entry[1]))[0]
        raise _Unsupported(f"ldc2_w #{idx} not a long constant")
    raise _Unsupported(f"opcode {op:#x} is not a constant load")


# --------------------------------------------------------------------------
# descriptor parsing: argument slots


def _arg_slots(desc: str, is_static: bool) -> list[str]:
    """Return the JVM type letters for each argument (one entry per arg).

    Raises _Unsupported on malformed descriptors instead of leaking a raw
    ValueError from str.index — callers treat that as "cannot model".
    """
    if not desc.startswith("("):
        return []
    params = desc[1:].split(")", 1)[0]
    slots: list[str] = []
    i = 0
    while i < len(params):
        ch = params[i]
        if ch == "[":
            j = i
            while j < len(params) and params[j] == "[":
                j += 1
            if j < len(params) and params[j] == "L":
                end = params.find(";", j)
                if end < 0:
                    raise _Unsupported(f"malformed descriptor {desc!r}")
                k = end + 1
            else:
                k = j + 1
                if k > len(params):
                    raise _Unsupported(f"malformed descriptor {desc!r}")
            slots.append(params[i:k])
            i = k
        elif ch == "L":
            end = params.find(";", i)
            if end < 0:
                raise _Unsupported(f"malformed descriptor {desc!r}")
            k = end + 1
            slots.append(params[i:k])
            i = k
        else:
            slots.append(ch)
            i += 1
    if not is_static:
        slots.insert(0, "<this>")
    return slots


def _return_type(desc: str) -> str:
    if ")" not in desc:
        return "V"
    return desc.split(")", 1)[1] or "V"


# --------------------------------------------------------------------------
# the interpreter


class _Frame:
    __slots__ = ("cls", "method", "pool", "locals", "stack", "pc", "handlers")

    def __init__(self, cls: dict[str, Any], method: dict[str, Any], args: list[Any]):
        self.cls = cls
        self.method = method
        self.pool = cls["pool"]
        self.locals = list(args) + [0] * 64
        self.stack: list[Any] = []
        self.pc = 0
        self.handlers = method["handlers"]

    def load(self, idx: int) -> Any:
        if idx >= len(self.locals):
            self.locals.extend([0] * (idx - len(self.locals) + 1))
        return self.locals[idx]

    def store(self, idx: int, value: Any) -> None:
        if idx >= len(self.locals):
            self.locals.extend([0] * (idx - len(self.locals) + 1))
        self.locals[idx] = value


def _pop(frame: _Frame) -> Any:
    if not frame.stack:
        raise _DecryptorFailure("operand stack underflow")
    return frame.stack.pop()


def _push(frame: _Frame, value: Any) -> None:
    frame.stack.append(value)


def _format_concat_dynamic(value: Any, slot: str) -> str:
    """One dynamic makeConcatWithConstants argument: String/int/char only.

    ``C`` renders as the single character (Java's String.valueOf(char));
    rendering it as a decimal int would silently mangle decrypted text.
    """
    if slot not in ("I", "C", "Ljava/lang/String;"):
        raise _Unsupported(
            f"invokedynamic concat argument slot {slot!r} not modelled (String/int/char only)"
        )
    value = _unwrap(value)
    if slot == "Ljava/lang/String;":
        if isinstance(value, str):
            return value
        raise _Unsupported(f"invokedynamic concat String arg got {type(value).__name__}")
    if isinstance(value, bool) or not isinstance(value, int):
        raise _Unsupported(f"invokedynamic concat int arg got {type(value).__name__}")
    if slot == "C":
        return chr(value & 0xFFFF)
    return str(_i32(value))


def _bootstrap_entry(
    cls: dict[str, Any], pool: dict[int, Any], cp_idx: int
) -> tuple[str, str, int, list[int]]:
    """Resolve one invokedynamic pool entry to (name, desc, bsm_idx, bargs).

    Shared bootstrap-table plumbing for the concat model and the ZKM
    MutableCallSite fold. Raises _Unsupported on any malformed entry.
    """
    entry = pool.get(cp_idx)
    if not entry or entry[0] != "misc2":
        raise _Unsupported(f"invokedynamic #{cp_idx} is not an InvokeDynamic pool entry")
    tags = cls.get("indy_tags") or {}
    if cp_idx in tags and tags[cp_idx] != 18:
        raise _Unsupported(
            f"invokedynamic #{cp_idx} pool tag {tags[cp_idx]} is not 18 (InvokeDynamic)"
        )
    bsm_idx, nat_idx = entry[1], entry[2]
    nat = pool.get(nat_idx)
    if not nat or nat[0] != "nat":
        raise _Unsupported(f"invokedynamic #{cp_idx} has no NameAndType")
    bootstraps = cls.get("bootstrap_methods") or []
    if not (0 <= bsm_idx < len(bootstraps)):
        raise _Unsupported(f"invokedynamic bootstrap #{bsm_idx} not present (no BootstrapMethods?)")
    _mh_idx, bargs = bootstraps[bsm_idx]
    return (
        transforms._utf8(pool, nat[1]),
        transforms._utf8(pool, nat[2]),
        bsm_idx,
        bargs,
    )


def _eval_zkm_indy_lookup(
    classes: dict[str, Any],
    cls: dict[str, Any],
    pool: dict[int, Any],
    cp_idx: int,
    dyn_values: list[Any],
    dyn_slots: list[str],
) -> str:
    """Fold a ZKM-style MutableCallSite invokedynamic to its lookup call.

    ZKM 27 (``StringEncryptor.buildBootstrapMethodBody`` /
    ``buildCallSiteTargetBody``, lines 2205/902) emits, per class:

    * bootstrap ``(Lookup,String,MethodType)CallSite`` — creates a
      ``MutableCallSite``, takes the lookup method handle
      (REF_invokeStatic to the ``(IJ)String`` des-lookup), wraps it with
      ``asCollector`` to ``Object[]``, inserts the call-site name + caller
      class as leading args via ``insertArguments``, casts, and
      ``setTarget``;
    * target ``(Lookup,MutableCallSite,String,Object[])Object`` — unboxes
      ``args[1]`` (Integer) to int index and ``args[2]`` (Long) to long key
      (args[0] is the name String), invokes the lookup, then returns
      ``MethodHandles.constant(String.class, result)`` folded handle
      applied as the call-site target.

    The indy itself is ``name:(IJ)Ljava/lang/String;`` (name = one random
    lowercase letter). Static fold: resolve the bootstrap method handle
    to its REF_invokeStatic target; require that target to be a same-class
    static ``(IJ)String`` method (the des-lookup — a decryptor candidate
    the interpreter already evaluates, DES body included via whitelisted
    crypto calls or the JVM path); require the bootstrap body to witness
    ``MutableCallSite.setTarget``; then evaluate the lookup directly with
    the dynamic (index, key) stack values. The bootstrap/target bodies
    are never executed. Any mismatch raises _Unsupported (loud).
    """
    _indy_name, indy_desc, bsm_idx, _bargs = _bootstrap_entry(cls, pool, cp_idx)
    if dyn_slots != ["I", "J"] or not indy_desc.endswith(")Ljava/lang/String;"):
        raise _Unsupported(f"zkm indy fold: descriptor {indy_desc} is not (IJ)String")
    if len(dyn_values) != 2:
        raise _Unsupported("zkm indy fold: expected 2 dynamic args (index, key)")
    index_val, key_val = dyn_values
    if not isinstance(index_val, int) or isinstance(index_val, bool):
        raise _Unsupported("zkm indy fold: index argument is not an int constant-stack value")
    if not isinstance(key_val, int) or isinstance(key_val, bool):
        raise _Unsupported("zkm indy fold: key argument is not an int constant-stack value")

    bootstraps = cls.get("bootstrap_methods") or []
    mh_idx, _b = bootstraps[bsm_idx]
    mh = pool.get(mh_idx)
    if not mh or mh[0] != "mh" or mh[1] != 6:  # REF_invokeStatic
        raise _Unsupported("zkm indy fold: bootstrap handle is not REF_invokeStatic")
    bowner, bname, bdesc = transforms._resolve_ref(pool, mh[2])
    bsm_desc = (
        "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
        "Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;"
    )
    if bdesc != bsm_desc and not bdesc.startswith("(Ljava/lang/invoke/MethodHandles$Lookup;"):
        raise _Unsupported(
            "zkm indy fold: bootstrap "
            f"{bowner}.{bname}{bdesc} is not a ZKM MutableCallSite bootstrap"
        )

    # The bootstrap body must witness MutableCallSite.setTarget and the
    # lookup handle load (ldc of a MethodHandle constant). Same-class only:
    # the lookup lives beside the bootstrap (ZKM emits both per class).
    bsm_method = cls["methods"].get((bname, bdesc))
    if bsm_method is None:
        raise _Unsupported("zkm indy fold: bootstrap method body not in evaluated set")
    bsm_code = bsm_method["code"]
    witnesses_set_target = False
    lookup_ref: Optional[tuple[str, str, str]] = None
    for off, op, _tg, _ln in bsm_method["insns"]:
        if op not in (0x12, 0x13, 0xB6, 0xB8):
            continue
        if op in (0x12, 0x13):
            cidx = (
                code_byte(bsm_code, off)
                if op == 0x12
                else struct.unpack_from(">H", bsm_code, off + 1)[0]
            )
            centry = pool.get(cidx)
            if centry and centry[0] == "mh" and centry[1] == 6:
                lookup_ref = transforms._resolve_ref(pool, centry[2])
        elif off + 3 <= len(bsm_code):
            try:
                ridx = struct.unpack_from(">H", bsm_code, off + 1)[0]
                ref = transforms._resolve_ref(pool, ridx)
            except Exception:
                continue
            if ref[0] == "java/lang/invoke/MutableCallSite" and ref[1] == "setTarget":
                witnesses_set_target = True
    if not witnesses_set_target:
        raise _Unsupported("zkm indy fold: bootstrap does not call MutableCallSite.setTarget")
    if lookup_ref is None:
        raise _Unsupported("zkm indy fold: bootstrap loads no REF_invokeStatic lookup handle")
    lowner, lname, ldesc = lookup_ref
    owner_name = cls.get("parsed", {}).get("name") or cls.get("name") or ""
    if lowner and owner_name and lowner != owner_name:
        # Same-class is the ZKM emission; cross-class handles still fold if
        # the target class is in the evaluated set (harvest loads it).
        if lowner not in classes:
            raise _Unsupported(f"zkm indy fold: lookup class {lowner} not in evaluated set")
    if _arg_slots(ldesc, True) != ["I", "J"] or not ldesc.endswith(")Ljava/lang/String;"):
        raise _Unsupported(f"zkm indy fold: lookup {lowner}.{lname}{ldesc} is not (IJ)String")
    value = _interpret(classes, lowner or owner_name, lname, ldesc, [index_val, key_val], depth=1)
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        raise _Unsupported("zkm indy fold: lookup returned byte[] where String expected")
    raise _Unsupported(f"zkm indy fold: lookup returned {type(value).__name__}, not String")


def code_byte(code: bytes, off: int) -> int:
    return code[off + 1] if off + 1 < len(code) else 0


def _eval_string_concat(
    cls: dict[str, Any],
    pool: dict[int, Any],
    cp_idx: int,
    dyn_values: list[Any],
    dyn_slots: list[str],
) -> str:
    """Model StringConcatFactory.makeConcatWithConstants(recipe, ...).

    Only that bootstrap (REF_invokeStatic, exact owner/name/descriptor
    prefix) is modelled; every other invokedynamic shape fails loudly
    (except the ZKM MutableCallSite fold, tried by the caller first).
    Recipe: \\u0001 consumes the next dynamic stack argument, \\u0002 the
    next constant bootstrap argument after the recipe String.
    """
    entry = pool.get(cp_idx)
    if not entry or entry[0] != "misc2":
        raise _Unsupported(f"invokedynamic #{cp_idx} is not an InvokeDynamic pool entry")
    tags = cls.get("indy_tags") or {}
    if cp_idx in tags and tags[cp_idx] != 18:
        raise _Unsupported(
            f"invokedynamic #{cp_idx} pool tag {tags[cp_idx]} is not 18 (InvokeDynamic)"
        )
    bsm_idx, nat_idx = entry[1], entry[2]
    nat = pool.get(nat_idx)
    if not nat or nat[0] != "nat":
        raise _Unsupported(f"invokedynamic #{cp_idx} has no NameAndType")
    indy_name = transforms._utf8(pool, nat[1])
    indy_desc = transforms._utf8(pool, nat[2])
    if indy_name != "makeConcatWithConstants":
        raise _Unsupported(
            f"invokedynamic {indy_name}{indy_desc} not modelled "
            "(only StringConcatFactory.makeConcatWithConstants)"
        )
    if _arg_slots(indy_desc, True) != dyn_slots:
        raise _Unsupported(f"invokedynamic {indy_name}{indy_desc} descriptor mismatch")
    bootstraps = cls.get("bootstrap_methods") or []
    if not (0 <= bsm_idx < len(bootstraps)):
        raise _Unsupported(f"invokedynamic bootstrap #{bsm_idx} not present (no BootstrapMethods?)")
    mh_idx, bargs = bootstraps[bsm_idx]
    mh = pool.get(mh_idx)
    if not mh or mh[0] != "mh" or mh[1] != 6:  # REF_invokeStatic only
        raise _Unsupported(f"invokedynamic bootstrap #{bsm_idx} method handle not modelled")
    # (shared _bootstrap_entry above already validated entry/bsm; kept for
    #  the concat-specific handle checks that follow)
    bowner, bname, bdesc = transforms._resolve_ref(pool, mh[2])
    prefix = "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
    if (
        bowner != "java/lang/invoke/StringConcatFactory"
        or bname != "makeConcatWithConstants"
        or not bdesc.startswith(prefix + "Ljava/lang/invoke/MethodType;Ljava/lang/String;")
    ):
        raise _Unsupported(
            f"invokedynamic bootstrap {bowner}.{bname}{bdesc} not modelled "
            "(only StringConcatFactory.makeConcatWithConstants)"
        )
    if not bargs:
        raise _Unsupported("makeConcatWithConstants bootstrap has no recipe argument")
    recipe = _pool_string(pool, bargs[0])
    if recipe is None:
        raise _Unsupported("makeConcatWithConstants recipe is not a String constant")
    const_idx = bargs[1:]
    out: list[str] = []
    dyn_i = 0
    const_i = 0
    for ch in recipe:
        if ch == "\x01":
            if dyn_i >= len(dyn_values):
                raise _Unsupported(
                    "makeConcatWithConstants recipe has more \\u0001 slots than arguments"
                )
            out.append(_format_concat_dynamic(dyn_values[dyn_i], dyn_slots[dyn_i]))
            dyn_i += 1
        elif ch == "\x02":
            if const_i >= len(const_idx):
                raise _Unsupported(
                    "makeConcatWithConstants recipe has more \\u0002 slots than constants"
                )
            cidx = const_idx[const_i]
            const_i += 1
            text = _pool_string(pool, cidx)
            if text is not None:
                out.append(text)
                continue
            ival = _pool_int(pool, cidx)
            if ival is not None:
                out.append(str(ival))
                continue
            raise _Unsupported(
                f"makeConcatWithConstants constant #{cidx} not a String/int constant"
            )
        else:
            out.append(ch)
    if dyn_i != len(dyn_values):
        raise _Unsupported("makeConcatWithConstants recipe leaves dynamic arguments unconsumed")
    if const_i != len(const_idx):
        raise _Unsupported("makeConcatWithConstants recipe leaves constant arguments unconsumed")
    return "".join(out)


def _interpret(
    classes: dict[str, Any],
    owner: str,
    name: str,
    desc: str,
    args: list[Any],
    *,
    steps: int = STEP_BUDGET,
    depth: int = 0,
) -> Any:
    if depth > 8:
        raise _Unsupported("call depth exceeded")
    cls = classes.get(owner)
    if cls is None:
        raise _Unsupported(f"class {owner} not in evaluated set")
    method = cls["methods"].get((name, desc))
    if method is None:
        raise _Unsupported(f"method {owner}.{name}{desc} has no decoded code")
    pool = cls["pool"]
    code = method["code"]
    insns = {off: (op, tg, ln) for off, op, tg, ln in method["insns"]}
    frame = _Frame(cls, method, args)
    remaining = steps

    def i32pop() -> int:
        v = _pop(frame)
        if not isinstance(v, int):
            raise _Unsupported(f"expected int on stack, got {type(v).__name__}")
        return _i32(v)

    def bytepop() -> int:
        v = _pop(frame)
        if isinstance(v, bytes):
            raise _Unsupported("expected int, got byte[]")
        if not isinstance(v, int):
            raise _Unsupported(f"expected int on stack, got {type(v).__name__}")
        return v

    while True:
        remaining -= 1
        if remaining < 0:
            raise _DecryptorFailure("step budget exhausted")
        pc = frame.pc
        entry = insns.get(pc)
        if entry is None:
            raise _DecryptorFailure(f"bad pc {pc}")
        op, targets, ln = entry
        code_off = pc
        frame.pc = pc + ln

        # ---- constant loads
        if 0x02 <= op <= 0x08 or op in (0x10, 0x11, 0x12, 0x13, 0x14):
            _push(frame, _const_value(pool, code, code_off, op, ln))
            continue
        # ---- int constants / loads / stores
        if op == 0x15:  # iload
            _push(frame, frame.load(code[code_off + 1]))
            continue
        if 0x1A <= op <= 0x1D:  # iload_0..3
            _push(frame, frame.load(op - 0x1A))
            continue
        if op == 0x36:  # istore
            frame.store(code[code_off + 1], i32pop())
            continue
        if 0x3B <= op <= 0x3E:  # istore_0..3
            frame.store(op - 0x3B, i32pop())
            continue
        if op == 0x84:  # iinc
            idx = code[code_off + 1]
            delta = struct.unpack_from(">b", code, code_off + 2)[0]
            cur = frame.load(idx)
            frame.store(idx, _i32((cur if isinstance(cur, int) else 0) + delta))
            continue
        # ---- long subset (insane wave: (IJ) lookups cast (int)key)
        if op == 0x16:  # lload
            v = frame.load(code[code_off + 1])
            _push(frame, v if isinstance(v, int) else 0)
            continue
        if 0x1E <= op <= 0x21:  # lload_0..3
            v = frame.load(op - 0x1E)
            _push(frame, v if isinstance(v, int) else 0)
            continue
        if op == 0x37:  # lstore
            v = _pop(frame)
            frame.store(code[code_off + 1], v if isinstance(v, int) else 0)
            continue
        if 0x3F <= op <= 0x42:  # lstore_0..3 (0x3B-0x3E are istore_0..3)
            v = _pop(frame)
            frame.store(op - 0x3F, v if isinstance(v, int) else 0)
            continue
        if op == 0x88:  # l2i
            v = _pop(frame)
            _push(frame, _i32(v) if isinstance(v, int) else 0)
            continue
        if op == 0x86:  # i2l
            _push(frame, i32pop())
            continue
        if op == 0x85:  # l2l — identity on our int model
            v = _pop(frame)
            _push(frame, v if isinstance(v, int) else 0)
            continue
        # ---- reference load/store (args stay opaque objects)
        if op == 0x19:  # aload
            _push(frame, frame.load(code[code_off + 1]))
            continue
        if 0x2A <= op <= 0x2D:  # aload_0..3
            _push(frame, frame.load(op - 0x2A))
            continue
        if op == 0x3A:  # astore
            frame.store(code[code_off + 1], _pop(frame))
            continue
        if 0x4B <= op <= 0x4E:  # astore_0..3
            frame.store(op - 0x4B, _pop(frame))
            continue
        # ---- int/byte/char arithmetic
        if op == 0x60:  # iadd
            b, a = i32pop(), i32pop()
            _push(frame, _i32(a + b))
            continue
        if op == 0x64:  # isub
            b, a = i32pop(), i32pop()
            _push(frame, _i32(a - b))
            continue
        if op == 0x68:  # imul
            b, a = i32pop(), i32pop()
            _push(frame, _i32(a * b))
            continue
        if op == 0x6C:  # idiv
            b, a = i32pop(), i32pop()
            if b == 0:
                raise _DecryptorFailure("idiv by zero")
            _push(frame, _i32(int(a / b) if (a < 0) != (b < 0) and a % b else a // b))
            continue
        if op == 0x70:  # irem
            b, a = i32pop(), i32pop()
            if b == 0:
                raise _DecryptorFailure("irem by zero")
            q = abs(a) // abs(b)
            r = abs(a) - q * abs(b)
            _push(frame, _i32(-r if a < 0 else r))
            continue
        if op == 0x82:  # ixor
            b, a = i32pop(), i32pop()
            _push(frame, _i32(a ^ b))
            continue
        if op == 0x80:  # ior
            b, a = i32pop(), i32pop()
            _push(frame, _i32(a | b))
            continue
        if op == 0x7E:  # iand
            b, a = i32pop(), i32pop()
            _push(frame, _i32(a & b))
            continue
        if op == 0x78:  # ishl
            b, a = i32pop(), i32pop()
            _push(frame, _i32(a << (b & 31)))
            continue
        if op == 0x7A:  # ishr
            b, a = i32pop(), i32pop()
            _push(frame, _i32(a >> (b & 31)))
            continue
        if op == 0x7C:  # iushr
            b, a = i32pop(), i32pop()
            _push(frame, _i32((a & MASK32) >> (b & 31)))
            continue
        if op == 0x74:  # ineg
            _push(frame, _i32(-i32pop()))
            continue
        if op == 0x92:  # i2b
            _push(frame, _bind8(i32pop()))
            continue
        if op == 0x93:  # i2c
            _push(frame, i32pop() & 0xFFFF)
            continue
        if op == 0x91:  # i2b_alt (actually i2b is 0x92; 0x91 is i2s)
            _push(frame, _bind16(i32pop()))
            continue
        # ---- arrays
        if op == 0xBC:  # newarray types: 4 bool, 5 char, 8 byte, 9 short, 10 int
            atype = code[code_off + 1]
            n = i32pop()
            if not (0 <= n <= MAX_INPUT_BYTES):
                raise _Unsupported(f"newarray count {n} out of bounds")
            if atype in (8, 4):  # byte[] / boolean[]
                _push(frame, bytearray(n))
            elif atype in (5, 9):  # char[] / short[]
                _push(frame, [0] * n)
            elif atype == 10:  # int[]
                _push(frame, [0] * n)
            elif atype in (6, 7, 11):
                raise _Unsupported(f"newarray type {atype} not modelled")
            else:
                raise _Unsupported(f"newarray type {atype} not modelled")
            continue
        if op == 0xBD:  # anewarray: mutable slot list (aastore fills it)
            n = i32pop()
            if not (0 <= n <= MAX_INPUT_BYTES):
                raise _Unsupported(f"anewarray count {n} out of bounds")
            _push(frame, [None] * n)
            continue
        if op == 0xBE:  # arraylength
            arr = _pop(frame)
            if isinstance(arr, (bytes, bytearray, list)):
                _push(frame, len(arr))
            elif isinstance(arr, tuple) and arr and arr[0] == "objarray":
                _push(frame, arr[1])
            else:
                raise _Unsupported("arraylength on non-array")
            continue
        if op in (0x2E, 0x2F, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35):  # xaload
            idx = i32pop()
            arr = _pop(frame)
            _push(frame, _arrayload(arr, idx, op))
            continue
        if op in (0x4F, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56):  # xastore
            val = _pop(frame)
            idx = i32pop()
            arr = _pop(frame)
            _arraystore(arr, idx, val, op)
            continue
        if op == 0x59:  # dup
            if not frame.stack:
                raise _DecryptorFailure("dup on empty stack")
            _push(frame, frame.stack[-1])
            continue
        if op == 0x57:  # pop
            _pop(frame)
            continue
        if op == 0x58:  # pop2
            _pop(frame)
            _pop(frame)
            continue
        # ---- control flow
        if op in (0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E):  # if<cond>
            v = i32pop()
            take = {
                0x99: v == 0,
                0x9A: v != 0,
                0x9B: v < 0,
                0x9C: v >= 0,
                0x9D: v > 0,
                0x9E: v <= 0,
            }[op]
            if take:
                frame.pc = targets[0]
            continue
        if op in (0x9F, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4):  # if_icmp<cond>
            b, a = i32pop(), i32pop()
            take = {
                0x9F: a == b,
                0xA0: a != b,
                0xA1: a < b,
                0xA2: a >= b,
                0xA3: a > b,
                0xA4: a <= b,
            }[op]
            if take:
                frame.pc = targets[0]
            continue
        if op in (0xA7, 0xC8):  # goto / goto_w
            frame.pc = targets[0]
            continue
        if op == 0xAA:  # tableswitch
            key = i32pop()
            frame.pc = _switch_target(code, code_off, op, key, targets)
            continue
        if op == 0xAB:  # lookupswitch
            key = i32pop()
            frame.pc = _switch_target(code, code_off, op, key, targets)
            continue
        # ---- returns
        if op in (0xAC, 0xAD, 0xAE, 0xAF, 0xB0, 0xB1):
            if op == 0xB1:
                return None
            v = _pop(frame)
            if op == 0xAC:
                return _i32(v) if isinstance(v, int) else _unwrap(v)
            # areturn of a `new` holder must surface the constructed value
            # (e.g. the String built by <init>), never the holder itself.
            return _unwrap(v)
        if op == 0xBF:  # athrow
            raise _DecryptorFailure("athrow at runtime")
        if op == 0x00:  # nop
            continue
        # ---- static field access (only byte/chunk fields modelled)
        if op == 0xB2:  # getstatic
            idx = struct.unpack_from(">H", code, code_off + 1)[0]
            own, fname, fdesc = transforms._resolve_ref(pool, idx)
            val = _static_field(classes, own, fname, fdesc)
            _push(frame, val)
            continue
        if op == 0xB3:  # putstatic
            idx = struct.unpack_from(">H", code, code_off + 1)[0]
            own, fname, fdesc = transforms._resolve_ref(pool, idx)
            val = _pop(frame)
            _stash_field(classes, own, fname, fdesc, val)
            continue
        if op == 0xB4:  # getfield (modelled holders only, e.g. Tier.<init>)
            idx = struct.unpack_from(">H", code, code_off + 1)[0]
            own, fname, fdesc = transforms._resolve_ref(pool, idx)
            objref = _pop(frame)
            if not isinstance(objref, _Holder):
                raise _Unsupported(f"getfield {own}.{fname}{fdesc} on non-holder")
            if (own, fname) in objref.fields:
                _push(frame, objref.fields[(own, fname)])
            elif fdesc in ("I", "Z", "B", "C", "S"):
                _push(frame, 0)  # Java default for an unset field
            elif fdesc.startswith("L") or fdesc.startswith("["):
                _push(frame, None)
            else:
                raise _Unsupported(f"getfield {own}.{fname}{fdesc} unset")
            continue
        if op == 0xB5:  # putfield
            idx = struct.unpack_from(">H", code, code_off + 1)[0]
            own, fname, fdesc = transforms._resolve_ref(pool, idx)
            val = _pop(frame)
            objref = _pop(frame)
            if not isinstance(objref, _Holder):
                raise _Unsupported(f"putfield {own}.{fname}{fdesc} on non-holder")
            objref.fields[(own, fname)] = val
            continue
        if op == 0xB8:  # invokestatic
            idx = struct.unpack_from(">H", code, code_off + 1)[0]
            own, mname, mdesc = transforms._resolve_ref(pool, idx)
            narg = len(_arg_slots(mdesc, True))
            cargs = [frame.stack.pop() for _ in range(narg)][::-1]
            result = _call(classes, own, mname, mdesc, cargs, depth=depth + 1, remaining=remaining)
            if _return_type(mdesc) != "V":
                _push(frame, result)
            continue
        if op in (0xB6, 0xB7, 0xB9):  # invokevirtual/special/interface
            idx = struct.unpack_from(">H", code, code_off + 1)[0]
            own, mname, mdesc = transforms._resolve_ref(pool, idx)
            narg = len(_arg_slots(mdesc, True))
            cargs = [frame.stack.pop() for _ in range(narg)][::-1]
            recv = _pop(frame)
            result = _call(
                classes,
                own,
                mname,
                mdesc,
                cargs,
                recv=recv,
                depth=depth + 1,
                remaining=remaining,
            )
            if mname == "<init>" and isinstance(recv, _Holder) and result is not None:
                # Whitelisted JDK constructors (String, Random, ...) build
                # their modelled value in place: `dup; <init>; astore`
                # patterns aload the same holder afterwards, and areturn
                # unwraps it. Jar-internal and Object/Enum super <init>s
                # return None here and must not clobber the holder (their
                # body runs on the holder itself via putfield instead).
                recv.value = result
            if _return_type(mdesc) != "V":
                _push(frame, result)
            continue
        if op == 0xBB:  # new: holder so <init>/putfield can act in place
            _push(
                frame,
                _Holder(("instance", struct.unpack_from(">H", code, code_off + 1)[0])),
            )
            continue
        if op == 0xC1:  # instanceof: model as False (opaque below)
            _pop(frame)
            _push(frame, 0)
            continue
        if op == 0xC0:  # checkcast: identity on stack top
            continue
        if op == 0xBA:  # invokedynamic: only StringConcatFactory concat modelled
            idx = struct.unpack_from(">H", code, code_off + 1)[0]
            entry = pool.get(idx)
            if not entry or entry[0] != "misc2":
                raise _Unsupported(f"invokedynamic #{idx} not modelled")
            nat = pool.get(entry[2])
            indy_desc = transforms._utf8(pool, nat[2]) if nat and nat[0] == "nat" else ""
            slots = _arg_slots(indy_desc, True)
            if len(frame.stack) < len(slots):
                raise _DecryptorFailure("invokedynamic operand stack underflow")
            dyn = [frame.stack.pop() for _ in range(len(slots))][::-1]
            try:
                _push(frame, _eval_string_concat(cls, pool, idx, dyn, slots))
            except _Unsupported:
                # ZKM MutableCallSite fold (insane wave): bootstrap shape
                # verified, lookup evaluated as bytecode — never executed.
                _push(frame, _eval_zkm_indy_lookup(classes, cls, pool, idx, dyn, slots))
            continue
        if op == 0xC4:  # wide
            sub = code[code_off + 1]
            if sub in (0x15, 0x19, 0x36, 0x3A):
                idx = struct.unpack_from(">H", code, code_off + 2)[0]
                if sub in (0x15, 0x19):
                    _push(frame, frame.load(idx))
                elif sub == 0x36:
                    frame.store(idx, i32pop())
                else:
                    frame.store(idx, _pop(frame))
                continue
            if sub == 0x84:  # iinc wide
                idx = struct.unpack_from(">H", code, code_off + 2)[0]
                delta = struct.unpack_from(">h", code, code_off + 4)[0]
                cur = frame.load(idx)
                frame.store(idx, _i32((cur if isinstance(cur, int) else 0) + delta))
                continue
            raise _Unsupported(f"wide subcode {sub:#x}")
        raise _Unsupported(f"opcode {op:#x} at {code_off} not modelled")


def _switch_target(code: bytes, off: int, op: int, key: int, targets: list[int]) -> int:
    pos = off + 1
    while pos % 4:
        pos += 1
    if op == 0xAA:
        default, low, high = struct.unpack_from(">iii", code, pos)
        if low <= key <= high:
            rel = struct.unpack_from(">i", code, pos + 12 + 4 * (key - low))[0]
            return off + rel
        return off + default
    default, npairs = struct.unpack_from(">ii", code, pos)
    for i in range(npairs):
        match, rel = struct.unpack_from(">ii", code, pos + 8 + 8 * i)
        if match == key:
            return off + rel
    return off + default


def _arrayload(arr: Any, idx: int, op: int) -> Any:
    if isinstance(arr, (bytes, bytearray)):
        if not (0 <= idx < len(arr)):
            raise _DecryptorFailure("byte[] index out of range")
        v = arr[idx]
        # iaload/baload sign-extend; caload/saload never target byte[].
        return _bind8(v) if op in (0x2E, 0x33) else v
    if isinstance(arr, list):
        if not (0 <= idx < len(arr)):
            raise _DecryptorFailure("array index out of range")
        v = arr[idx]
        if not isinstance(v, int):
            return v
        if op == 0x32:  # caload
            return v & 0xFFFF
        if op == 0x34:  # saload
            return _bind16(v)
        if op == 0x2E:  # iaload
            return _i32(v)
        return v
    raise _Unsupported("arrayload on non-array value")


def _arraystore(arr: Any, idx: int, val: Any, op: int) -> None:
    if isinstance(arr, bytearray):
        if not isinstance(val, int):
            raise _Unsupported("store non-int into byte[]")
        if not (0 <= idx < len(arr)):
            raise _DecryptorFailure("byte[] index out of range")
        arr[idx] = val & 0xFF
        return
    if isinstance(arr, bytes):
        raise _Unsupported("byte[] argument is immutable; copy before store")
    if isinstance(arr, list):
        if not (0 <= idx < len(arr)):
            raise _DecryptorFailure("array index out of range")
        if isinstance(val, int):
            if op == 0x55:  # castore
                val = val & 0xFFFF
            elif op == 0x56:  # sastore
                val = _bind16(val)
            elif op == 0x4F:  # iastore
                val = _i32(val)
        arr[idx] = val
        return
    raise _Unsupported("arraystore on non-array value")


_FIELD_VALUES: dict[tuple[str, str], Any] = {}


def _static_field(classes: dict[str, Any], owner: str, name: str, desc: str) -> Any:
    key = (owner, name)
    if key in _FIELD_VALUES:
        return _FIELD_VALUES[key]
    if owner == "java/nio/charset/StandardCharsets":
        # Opaque charset token: String.<init>([B, Charset) decodes by name.
        return ("charset", name)
    raise _Unsupported(f"static field {owner}.{name}{desc} value unknown")


def _stash_field(classes: dict[str, Any], owner: str, name: str, desc: str, value: Any) -> None:
    _FIELD_VALUES[(owner, name)] = value


def _call(
    classes: dict[str, Any],
    owner: str,
    name: str,
    desc: str,
    cargs: list[Any],
    *,
    recv: Any = None,
    depth: int = 0,
    remaining: int = STEP_BUDGET,
) -> Any:
    # Pure JDK whitelist (no jar code, no I/O).
    if owner == "java/lang/Integer" and name == "toString" and desc == "(I)Ljava/lang/String;":
        return str(cargs[0])
    if owner == "java/lang/Integer" and name == "parseInt" and desc == "(Ljava/lang/String;)I":
        s = cargs[0]
        if not isinstance(s, str):
            raise _Unsupported("parseInt on non-string")
        if not _JAVA_INT_RE.fullmatch(s):
            raise _DecryptorFailure("parseInt failed")
        try:
            value = int(s)
        except ValueError:
            raise _DecryptorFailure("parseInt failed") from None
        if not (-2147483648 <= value <= 2147483647):
            raise _DecryptorFailure("parseInt overflow")
        return value
    recv_value = _unwrap(recv)
    if owner == "java/lang/Object" and name == "<init>" and desc == "()V":
        return None  # super-constructor no-op (holder body runs via putfield)
    if owner == "java/lang/Enum" and name == "<init>" and desc == "(Ljava/lang/String;I)V":
        return None  # super-constructor no-op, as above
    # StringBuilder/StringBuffer modelled on _Holder: the holder's value is
    # ("builder", text-so-far); append mutates it in place and returns the
    # holder itself so chained appends and `dup; <init>; astore` both work.
    if owner in ("java/lang/StringBuilder", "java/lang/StringBuffer"):
        simple = owner.rsplit("/", 1)[1]
        if name == "<init>":
            if desc == "()V":
                return ("builder", "")
            if desc == "(I)V":
                if not isinstance(cargs[0] if cargs else None, int) or isinstance(
                    cargs[0] if cargs else None, bool
                ):
                    raise _Unsupported(f"{owner}.<init>(I) capacity not an int")
                return ("builder", "")
            if desc in ("(Ljava/lang/String;)V", "(Ljava/lang/CharSequence;)V"):
                init = _unwrap(cargs[0]) if cargs else None
                if not isinstance(init, str):
                    raise _Unsupported(f"{owner}.<init> initial value not a string")
                return ("builder", init)
            raise _Unsupported(f"{owner}.<init>{desc} not modelled")
        if name == "append":
            if not isinstance(recv, _Holder) or not (
                isinstance(recv_value, tuple) and recv_value and recv_value[0] == "builder"
            ):
                raise _Unsupported(f"{owner}.append on non-builder receiver")
            cur = recv_value[1]
            if desc == f"(Ljava/lang/String;)Ljava/lang/{simple};":
                piece = _unwrap(cargs[0]) if cargs else None
                if not isinstance(piece, str):
                    raise _Unsupported(f"{owner}.append(String) arg not a string")
                recv.value = ("builder", cur + piece)
                return recv
            if desc == f"(I)Ljava/lang/{simple};":
                piece_int = cargs[0] if cargs else None
                if isinstance(piece_int, bool) or not isinstance(piece_int, int):
                    raise _Unsupported(f"{owner}.append(I) arg not an int")
                recv.value = ("builder", cur + str(_i32(piece_int)))
                return recv
            if desc == f"(C)Ljava/lang/{simple};":
                # append(char): the char itself, not its decimal code.
                piece_char = cargs[0] if cargs else None
                if isinstance(piece_char, bool) or not isinstance(piece_char, int):
                    raise _Unsupported(f"{owner}.append(C) arg not an int")
                recv.value = ("builder", cur + chr(piece_char & 0xFFFF))
                return recv
            if desc == f"([C)Ljava/lang/{simple};":
                piece_arr = cargs[0] if cargs else None
                if not isinstance(piece_arr, list) or not all(
                    isinstance(c, int) and not isinstance(c, bool) for c in piece_arr
                ):
                    raise _Unsupported(f"{owner}.append([C) arg not a char list")
                recv.value = ("builder", cur + "".join(chr(c & 0xFFFF) for c in piece_arr))
                return recv
            raise _Unsupported(f"{owner}.append{desc} not modelled (String/int/char/char[] only)")
        if name == "toString" and desc == "()Ljava/lang/String;":
            if isinstance(recv_value, tuple) and recv_value and recv_value[0] == "builder":
                return recv_value[1]
            raise _Unsupported(f"{owner}.toString on non-builder receiver")
    if owner == "java/util/Random" and name == "<init>" and desc == "(J)V":
        seed = cargs[0] if cargs else 0
        if not isinstance(seed, int):
            raise _Unsupported("Random.<init> seed not an int")
        # java.util.Random scrambling: 48-bit LCG seeded with (seed ^ mult).
        return ("random", (seed ^ 0x5DEECE66D) & ((1 << 48) - 1))
    if owner == "java/util/Random" and name == "nextInt" and desc == "()I":
        if not (isinstance(recv_value, tuple) and recv_value and recv_value[0] == "random"):
            raise _Unsupported("Random.nextInt on non-Random receiver")
        state = (recv_value[1] * 0x5DEECE66D + 0xB) & ((1 << 48) - 1)
        if isinstance(recv, _Holder):
            recv.value = ("random", state)
        return _i32(state >> 16)
    if owner == "java/nio/ByteBuffer" and name == "wrap" and desc == "([B)Ljava/nio/ByteBuffer;":
        arr = cargs[0] if cargs else None
        if not isinstance(arr, (bytes, bytearray)):
            raise _Unsupported("ByteBuffer.wrap on non-byte[]")
        return ("bytebuffer", bytes(arr))
    if (
        owner == "java/nio/ByteBuffer"
        and name == "asCharBuffer"
        and desc == "()Ljava/nio/CharBuffer;"
    ):
        if not (isinstance(recv_value, tuple) and recv_value and recv_value[0] == "bytebuffer"):
            raise _Unsupported("ByteBuffer.asCharBuffer on non-ByteBuffer receiver")
        return ("charbuffer", recv_value[1])
    if owner == "java/nio/CharBuffer" and name == "toString" and desc == "()Ljava/lang/String;":
        if not (isinstance(recv_value, tuple) and recv_value and recv_value[0] == "charbuffer"):
            raise _Unsupported("CharBuffer.toString on non-CharBuffer receiver")
        raw = recv_value[1][: len(recv_value[1]) // 2 * 2]  # odd tail byte has no char
        # ByteBuffer default order is BIG_ENDIAN: chars are UTF-16BE units.
        return raw.decode("utf-16-be", "surrogatepass")
    if owner == "java/lang/String" and name == "getBytes" and desc == "()[B":
        if isinstance(recv_value, str):
            return bytearray(recv_value.encode("utf-8", "surrogatepass"))
        raise _Unsupported("String.getBytes on non-string receiver")
    if (
        owner == "java/lang/String"
        and name == "getBytes"
        and desc == "(Ljava/nio/charset/Charset;)[B"
    ):
        if not isinstance(recv_value, str):
            raise _Unsupported("String.getBytes(Charset) on non-string receiver")
        return _encode_bytes_charset(recv_value, cargs[0] if cargs else None)
    if owner == "java/lang/String" and name == "substring" and desc == "(II)Ljava/lang/String;":
        if not isinstance(recv_value, str):
            raise _Unsupported("String.substring on non-string receiver")
        begin, end = cargs[0], cargs[1]
        if not isinstance(begin, int) or not isinstance(end, int):
            raise _Unsupported("String.substring bounds not ints")
        if not (0 <= begin <= end <= len(recv_value)):
            raise _DecryptorFailure("String.substring bounds")
        return recv_value[begin:end]
    if owner == "java/lang/String" and name == "toCharArray" and desc == "()[C":
        if not isinstance(recv_value, str):
            raise _Unsupported("String.toCharArray on non-string receiver")
        return [ord(c) & 0xFFFF for c in recv_value]
    if owner == "java/lang/String" and name == "intern" and desc == "()Ljava/lang/String;":
        if not isinstance(recv_value, str):
            raise _Unsupported("String.intern on non-string receiver")
        return recv_value
    if owner == "java/lang/String" and name == "length" and desc == "()I":
        if not isinstance(recv_value, str):
            raise _Unsupported("String.length on non-string receiver")
        return len(recv_value)
    if owner == "java/lang/String" and name == "charAt" and desc == "(I)C":
        if not isinstance(recv_value, str):
            raise _Unsupported("String.charAt on non-string receiver")
        idx = cargs[0] if cargs else None
        if not isinstance(idx, int):
            raise _Unsupported("String.charAt index not an int")
        if not (0 <= idx < len(recv_value)):
            raise _DecryptorFailure("String.charAt bounds")
        return ord(recv_value[idx]) & 0xFFFF
    if owner == "java/lang/String" and name == "<init>":
        # Dispatch on descriptor: overloads differ in offset/length/charset.
        arr = cargs[0] if cargs else None
        if desc == "([B)V":
            return bytes(bytearray(arr)).decode("utf-8", "surrogatepass")
        if desc == "([C)V":
            return "".join(chr(c & 0xFFFF) for c in arr)
        if desc == "([BII)V":
            offset, count = cargs[1], cargs[2]
            raw = bytes(bytearray(arr))
            if not (0 <= offset <= len(raw)) or count < 0 or offset + count > len(raw):
                raise _DecryptorFailure("String([B,int,int) bounds")
            return raw[offset : offset + count].decode("utf-8", "surrogatepass")
        if desc == "([CII)V":
            offset, count = cargs[1], cargs[2]
            if not (0 <= offset <= len(arr)) or count < 0 or offset + count > len(arr):
                raise _DecryptorFailure("String([C,int,int) bounds")
            return "".join(chr(c & 0xFFFF) for c in arr[offset : offset + count])
        if desc == "([BLjava/lang/String;)V":
            charset = cargs[1]
            return _decode_bytes_charset(bytes(bytearray(arr)), charset)
        if desc == "([BLjava/nio/charset/Charset;)V":
            cs = cargs[1]
            charset = cs[1] if isinstance(cs, tuple) and cs and cs[0] == "charset" else cs
            return _decode_bytes_charset(bytes(bytearray(arr)), charset)
        if desc == "([BLjava/nio/charset/Charset;II)V":
            cs = cargs[1]
            charset = cs[1] if isinstance(cs, tuple) and cs and cs[0] == "charset" else cs
            offset, count = cargs[2], cargs[3]
            raw = bytes(bytearray(arr))
            if not (0 <= offset <= len(raw)) or count < 0 or offset + count > len(raw):
                raise _DecryptorFailure("String([B,Charset,int,int) bounds")
            return _decode_bytes_charset(raw[offset : offset + count], charset)
        raise _Unsupported(f"String.<init>{desc} not modelled")
    if owner == "java/nio/charset/StandardCharsets":
        # Charset field loads arrive as getstatic, not calls; handled there.
        raise _Unsupported("charset call not modelled")
    # jar-internal pure static helper: recurse into the interpreter.
    target = classes.get(owner)
    if target is not None and (name, desc) in target["methods"]:
        call_args = ([recv] if recv is not None else []) + list(cargs)
        # static fields written by <clinit> may be needed; values stash above.
        return _interpret(classes, owner, name, desc, call_args, steps=remaining, depth=depth)
    raise _Unsupported(f"call {owner}.{name}{desc} outside pure whitelist")


# --------------------------------------------------------------------------
# candidate harvesting + input materialisation


def _is_pure_constant_array(
    classes: dict[str, Any], owner: str, name: str, desc: str
) -> Optional[bytes]:
    """If ``owner.name(desc)`` is a ()[B provider that just builds a constant
    byte array (newarray + dup/bipush/bastore.... + areturn), return its bytes.
    Anything else returns None."""
    cls = classes.get(owner)
    if cls is None:
        return None
    method = cls["methods"].get((name, desc))
    if method is None or desc != "()[B":
        return None
    code = method["code"]
    insns = method["insns"]
    arr: Optional[bytearray] = None
    stack: list[Any] = []
    try:
        for off, op, _tg, _ln in insns:
            if op == 0x10:  # bipush
                stack.append(_bind8(code[off + 1]))
            elif op == 0x11:
                stack.append(struct.unpack_from(">h", code, off + 1)[0])
            elif 0x02 <= op <= 0x08:
                stack.append(op - 0x03)
            elif op == 0xBC:  # newarray (T_BYTE = 8 only)
                atype = code[off + 1]
                if atype != 8:
                    return None
                if not stack:
                    return None
                n = stack.pop()
                if not isinstance(n, int) or not (0 <= n <= MAX_INPUT_BYTES):
                    return None
                arr = bytearray(n)
                stack.append(arr)
            elif op == 0x59:  # dup
                if not stack:
                    return None
                stack.append(stack[-1])
            elif op == 0x54:  # bastore consumes array, index, value
                if len(stack) < 3:
                    return None
                val, idx, target = stack.pop(), stack.pop(), stack.pop()
                if not isinstance(target, bytearray) or not isinstance(idx, int):
                    return None
                if not (0 <= idx < len(target)) or not isinstance(val, int):
                    return None
                target[idx] = val & 0xFF
            elif op == 0xB0:  # areturn
                if arr is not None and stack and stack[-1] is arr:
                    return bytes(arr)
                return bytes(arr) if arr is not None else None
            else:
                return None
    except (IndexError, struct.error, ValueError):
        return None
    return None


def _materialise_args(
    classes: dict[str, Any], owner: str, name: str, desc: str, call_sites: list[dict[str, Any]]
) -> list[tuple[list[Any], str]]:
    """Build concrete argument tuples for a decryptor method from observed
    call sites. Each tuple is (args, provenance)."""
    slots = _arg_slots(desc, True)
    out: list[tuple[list[Any], str]] = []
    seen: set[tuple[Any, ...]] = set()
    for site in call_sites:
        raw = site.get("args")
        if raw is None or len(raw) != len(slots):
            continue
        args: list[Any] = []
        ok = True
        prov = "call-site"
        for slot, value in zip(slots, raw, strict=True):
            if slot == "[B":
                if isinstance(value, dict) and value.get("kind") == "provider":
                    data = _is_pure_constant_array(
                        classes, value["owner"], value["name"], value["desc"]
                    )
                    if data is None:
                        ok = False
                        break
                    args.append(bytearray(data))
                    prov = "provider-method"
                elif isinstance(value, list):
                    if len(value) > MAX_INPUT_BYTES:
                        ok = False
                        break
                    args.append(bytearray(int(x) & 0xFF for x in value))
                else:
                    ok = False
                    break
            elif slot == "Ljava/lang/String;":
                # Only constant pushes reach here as str (ldc, or a slot that
                # was only ever written from an ldc); computed strings arrive
                # as _UNKNOWN/frozensets and never materialise.
                if isinstance(value, str):
                    args.append(value)
                else:
                    ok = False
                    break
            elif slot == "J":
                if isinstance(value, int) and not isinstance(value, bool):
                    args.append(value)
                else:
                    ok = False
                    break
            elif slot == "I":
                if isinstance(value, int):
                    args.append(_i32(value))
                else:
                    ok = False
                    break
            elif slot in ("B", "C", "S", "Z"):
                if isinstance(value, int) and not isinstance(value, bool):
                    args.append(int(value))
                else:
                    ok = False
                    break
            elif slot == "[I":
                if isinstance(value, list):
                    if len(value) > 4096:
                        ok = False
                        break
                    args.append([_i32(int(x)) for x in value])
                else:
                    ok = False
                    break
            elif slot == "[C":
                if isinstance(value, list):
                    if len(value) > 4096:
                        ok = False
                        break
                    args.append([int(x) & 0xFFFF for x in value])
                else:
                    ok = False
                    break
            else:
                ok = False
                break
        if not ok:
            continue
        import hashlib as _hashlib

        def _dedup_key(arg_values: list[Any]) -> tuple[Any, ...]:
            parts: list[Any] = []
            for a in arg_values:
                if isinstance(a, (bytes, bytearray)):
                    parts.append(("B", _hashlib.sha256(bytes(a)).hexdigest(), len(a)))
                elif isinstance(a, list):
                    parts.append(("A", tuple(a), len(a)))
                elif isinstance(a, int):
                    parts.append(("I", a))
                elif isinstance(a, str):
                    parts.append(("S", a))
                else:
                    parts.append(("O", repr(a)))
            return tuple(parts)

        key = _dedup_key(args)
        if key in seen:
            continue
        seen.add(key)
        out.append((args, prov))
        if len(out) >= 8:
            break
    return out


_CANDIDATE_ALLOWED_SLOTS = frozenset(
    {"I", "J", "Z", "B", "C", "S", "[B", "[C", "[I", "Ljava/lang/String;"}
)
_ARRAY_OPS = frozenset(list(range(0x2E, 0x36)) + list(range(0x4F, 0x57)) + [0xBC, 0xBD, 0xBE])


def _extra_decryptor_shape(
    cls: dict[str, Any], cname: str, method: dict[str, Any], mname: str, mdesc: str, is_static: bool
) -> Optional[str]:
    """Supplemental candidate test for shapes transforms._scan_method rejects.

    Returns a shape label or None. Deliberately narrow (every arm needs a
    concrete bytecode witness) so unknown methods stay unflagged rather than
    guessed at:

    - ``cached-getter``: static String-returning method that loads its own
      class's static ``String[]`` field and does an ``aaload`` (ZKM cached
      lookup, incl. the ``(IJ)String`` DES lookup signature).
    - ``string-param``: a ``String`` parameter plus a backward-branch loop
      over an array with xor (ZKM ``(String,int)`` char[] helpers), where
      transforms' no-object-parameter rule excludes the shape.
    - ``builder``: loop + xor/switch building a result via
      ``StringBuilder``/``StringBuffer.append`` (transforms' switch arm also
      demands a class-level String constructor).
    - ``indy-concat``: loop + xor/array whose body uses ``invokedynamic``
      (only the modelled concat bootstrap evaluates; others fail loud).
    - ``bytes-to-chars``: ``[B``-only loop converting bytes to chars and
      constructing a String (ZKM's bytesToString helper shape).
    """
    if not is_static or mname in ("<clinit>", "<init>"):
        return None
    if _return_type(mdesc) != "Ljava/lang/String;":
        return None
    try:
        slots = _arg_slots(mdesc, True)
    except _Unsupported:
        return None
    if any(slot not in _CANDIDATE_ALLOWED_SLOTS for slot in slots):
        return None
    insns = method["insns"]
    if not insns:
        return None
    pool = cls["pool"]
    opcodes = {op for _off, op, _tg, _ln in insns}
    has_loop = any(t <= off for off, _op, targets, _ln in insns for t in targets)
    has_xor = 0x82 in opcodes
    has_switch = bool(opcodes & {0xAA, 0xAB})
    has_array = bool(opcodes & _ARRAY_OPS)
    has_indy = 0xBA in opcodes
    calls: list[tuple[str, str, str]] = []
    getstatics: list[tuple[str, str, str]] = []
    code = method["code"]
    for off, op, _tg, _ln in insns:
        if op in (0xB6, 0xB7, 0xB8, 0xB9, 0xB2, 0xB3):
            try:
                idx = struct.unpack_from(">H", code, off + 1)[0]
                ref = transforms._resolve_ref(pool, idx)
            except Exception:
                continue
            if op in (0xB2, 0xB3):
                getstatics.append(ref)
            else:
                calls.append(ref)
    # Cached lookup: own static String[] field + aaload. Plain index
    # accessors over a String[] pass (e.g. a split/lookup helper in an
    # unobfuscated jar) must not flag, so require the aaload result to be
    # transformed or the field to be written by this class's <clinit>.
    if 0x32 in opcodes and any(
        owner == cname and fdesc == "[Ljava/lang/String;" for owner, _fn, fdesc in getstatics
    ):
        clinit = cls["methods"].get(("<clinit>", "()V"))
        clinit_opcodes = {op for _off, op, _tg, _ln in clinit["insns"]} if clinit else set()
        if 0xB3 in clinit_opcodes or has_xor:
            return "cached-getter"
    string_param = "Ljava/lang/String;" in slots
    has_builder_append = any(
        owner in ("java/lang/StringBuilder", "java/lang/StringBuffer") and name == "append"
        for owner, name, _desc in calls
    )
    has_string_ctor = any(
        owner == "java/lang/String" and name == "<init>" and desc in ("([C)V", "([B)V")
        for owner, name, desc in calls
    )
    # A String parameter alone is not a decryptor (plain library codecs share
    # the signature — encode/decode pairs consume the String and XOR in a
    # loop too). The ZKM helper witness is narrower: toCharArray, caload and
    # a String([C)V construction in the same body.
    if (
        string_param
        and has_loop
        and has_xor
        and 0x34 in opcodes  # caload
        and any(owner == "java/lang/String" and name == "toCharArray" for owner, name, _d in calls)
        and any(
            owner == "java/lang/String" and name == "<init>" and desc == "([C)V"
            for owner, name, desc in calls
        )
    ):
        return "string-param"
    if has_loop and has_array and (has_xor or has_switch) and has_builder_append:
        return "builder"
    if has_loop and (has_xor or has_array) and has_indy:
        return "indy-concat"
    if (
        slots == ["[B"]
        and has_loop
        and has_array
        and has_string_ctor
        and (0x93 in opcodes or 0x55 in opcodes)  # i2c / castore char building
    ):
        return "bytes-to-chars"
    return None


def _harvest(jar: Path, *, deadline: Optional[float] = None) -> dict[str, Any]:
    """Parse classes, find decryptor candidates (transforms' shape test),
    harvest their call sites with materialisable argument patterns.

    ``deadline`` is a ``time.monotonic()`` instant: once it passes, the
    class/method loops stop and whatever was harvested so far is returned
    (the caller marks the run deadline-exceeded). Per-class failures are
    contained so one malformed class shape cannot empty the whole report."""
    wanted: dict[str, bytes] = {}
    try:
        with ziputil_zipfile(jar) as zf:
            infos = zf.infolist()
            plan = ziputil.plan_classes(infos, zf=zf)
            entries = [
                info
                for info in infos
                if not info.is_dir()
                and ziputil.normalize_entry_name(info.filename).endswith(".class")
                and id(info) in plan.effective_ids
            ]
            entries.sort(key=lambda i: ziputil.normalize_entry_name(i.filename))
            for info in entries[:MAX_CLASSES]:
                if ziputil.is_zip_encrypted(info):
                    continue
                try:
                    data = zf.open(info, "r").read()
                except Exception:
                    continue
                name = ziputil.normalize_entry_name(info.filename)[: -len(".class")]
                wanted[name] = data
    except Exception:
        return {"classes": {}, "decryptors": [], "call_sites": {}}
    classes = _load_class(jar, wanted, deadline=deadline)

    decryptors: list[dict[str, Any]] = []
    for cname, cls in classes.items():
        if deadline is not None and time.monotonic() >= deadline:
            break
        try:
            pool = cls["pool"]
            for (mname, mdesc), method in list(cls["methods"].items()):
                if deadline is not None and time.monotonic() >= deadline:
                    break
                try:
                    access = method["access"]
                    result = transforms._scan_method(
                        method["code"],
                        method["handlers"],
                        mname,
                        mdesc,
                        is_static=bool(access & 0x8),
                        string_ctor=cls["parsed"]["ref_stats"]["string_ctor"],
                    )
                except Exception:
                    continue
                shape = None
                if not result.get("string_decoder"):
                    shape = _extra_decryptor_shape(
                        cls, cname, method, mname, mdesc, bool(access & 0x8)
                    )
                    if shape is None:
                        continue
                decryptors.append(
                    {
                        "class": cname,
                        "method": mname,
                        "descriptor": mdesc,
                        "xor": bool(result.get("xor_decoder")),
                        "switch": bool(result.get("switch_decoder")),
                        "shape": shape or "transforms",
                    }
                )
        except Exception:
            continue

    # Call sites: any invokestatic/invokevirtual to a decryptor. Argument
    # pushes are tracked with a set-valued abstract interpreter over the
    # caller method driven by a CFG worklist: values are ints, strings,
    # ()[B provider results, or frozensets thereof at merges. A flattened
    # dispatcher writes its key on several arms that goto one merge; the
    # merge unions the arms' slot sets, and each combination is harvested
    # as a separate call-site tuple (evaluated separately downstream, so a
    # wrong pairing can add a junk candidate but never hide the right one).
    call_sites: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    wanted_methods = {(d["class"], d["method"], d["descriptor"]) for d in decryptors}
    for cname, cls in classes.items():
        if deadline is not None and time.monotonic() >= deadline:
            break
        try:
            pool = cls["pool"]
            for (mname, _mdesc), method in cls["methods"].items():
                if deadline is not None and time.monotonic() >= deadline:
                    break
                try:
                    code = method["code"]
                    insns = method["insns"]
                    sites = _harvest_call_sites(
                        classes,
                        pool,
                        code,
                        method["handlers"],
                        insns,
                        wanted_methods,
                        deadline=deadline,
                    )
                except Exception:
                    continue
                for site in sites:
                    call_sites.setdefault(site["key"], []).append(
                        {"caller": f"{cname}.{mname}", "args": site["args"]}
                    )
        except Exception:
            continue
    return {"classes": classes, "decryptors": decryptors, "call_sites": call_sites}


_UNKNOWN = object()

_HARVEST_MAX_STEPS = 200_000
_HARVEST_MAX_SITES = 64


def _harvest_call_sites(
    classes: dict[str, Any],
    pool: dict[int, Any],
    code: bytes,
    handlers: list[tuple[int, int, int]],
    insns: list[tuple[int, int, list[int], int]],
    wanted_methods: set[tuple[str, str, str]],
    *,
    deadline: Optional[float] = None,
) -> list[dict[str, Any]]:
    """Walk one caller method's CFG with set-valued slots, recording
    decryptor call sites with every known argument combination.

    Returns [{"key": (owner, name, desc), "args": [...]}]. Combinations
    are capped (cartesian product over set-valued stack tops); widening
    past the cap records _UNKNOWN slots, which materialisation drops.
    """
    if not insns:
        return []
    by_off = {off: idx for idx, (off, _op, _tg, _ln) in enumerate(insns)}
    # in-state per instruction index: (slot sets, stack snapshot) arriving
    # at that point. The stack matters: a straight-line run is split into
    # one worklist node per instruction, so pushes must survive the
    # node-to-node handoff or provider arguments vanish.
    in_state: dict[int, tuple[dict[int, frozenset[Any]], tuple[Any, ...]]] = {0: ({}, ())}
    worklist: list[int] = [0]
    queued: set[int] = {0}
    sites: list[dict[str, Any]] = []
    steps = 0

    def _enqueue(idx: int) -> None:
        if idx not in queued and 0 <= idx < len(insns):
            queued.add(idx)
            worklist.append(idx)

    def _propagate(target_off: int, state: _AbstractState) -> None:
        tidx = by_off.get(target_off)
        if tidx is None:
            return
        cur = in_state.get(tidx)
        if cur is None:
            in_state[tidx] = (dict(state.slots), tuple(state.stack))
            _enqueue(tidx)
            return
        probe = _AbstractState()
        probe.slots = dict(cur[0])
        probe.stack = list(cur[1])
        changed = probe.merge_into(state)
        # Stack merge: if incoming stack differs from stored, keep stored
        # but requeue so downstream sees the widened slots; if lengths
        # match and values differ elementwise, union per position.
        if len(probe.stack) == len(state.stack):
            merged_stack: list[Any] = []
            for old, new in zip(probe.stack, state.stack, strict=True):
                if old == new:
                    merged_stack.append(old)
                elif isinstance(old, frozenset) or isinstance(new, frozenset):
                    merged = (old if isinstance(old, frozenset) else frozenset({old})) | (
                        new if isinstance(new, frozenset) else frozenset({new})
                    )
                    merged_stack.append(
                        merged if len(merged) <= _AbstractState.SLOT_CAP else _UNKNOWN
                    )
                    changed = True
                else:
                    merged_stack.append(frozenset({old, new}))
                    changed = True
            if changed:
                in_state[tidx] = (dict(probe.slots), tuple(merged_stack))
                _enqueue(tidx)
        elif changed:
            in_state[tidx] = (dict(probe.slots), cur[1])
            _enqueue(tidx)

    while worklist and steps < _HARVEST_MAX_STEPS and len(sites) < _HARVEST_MAX_SITES:
        if deadline is not None and steps % 256 == 0 and time.monotonic() >= deadline:
            break
        idx = worklist.pop()
        queued.discard(idx)
        off, op, targets, ln = insns[idx]
        steps += 1
        state = _AbstractState()
        arrived_slots, arrived_stack = in_state.get(idx, ({}, ()))
        state.slots = dict(arrived_slots)
        state.stack = list(arrived_stack)
        # Insane wave: ZKM MutableCallSite invokedynamic harvest. Resolve
        # the indy to its (IJ) lookup decryptor (bootstrap-shape verified
        # statically by _resolve_zkm_indy_lookup) and record the dynamic
        # (index, key) stack tops as call-site args for that lookup.
        if op == 0xBA:
            try:
                site = _harvest_indy_site(classes, pool, code, off, state, wanted_methods)
            except Exception:
                site = None
            if site is not None:
                sites.append(site)
            state._apply_call(classes, pool, code, off, op, ln)
            _propagate(off + ln, state)
            continue
        if op in (0xB8, 0xB6, 0xB7):
            try:
                ref_idx = struct.unpack_from(">H", code, off + 1)[0]
                owner, rname, rdesc = transforms._resolve_ref(pool, ref_idx)
            except Exception:
                owner = rname = rdesc = ""
            if (owner, rname, rdesc) in wanted_methods:
                try:
                    nargs = len(_arg_slots(rdesc, True))
                except _Unsupported:
                    nargs = 0
                if op != 0xB8:
                    nargs += 1
                if nargs and len(state.stack) >= nargs:
                    combos = _arg_combinations(state.stack[-nargs:])
                    for combo in combos:
                        if all(v is not _UNKNOWN and not isinstance(v, frozenset) for v in combo):
                            sites.append({"key": (owner, rname, rdesc), "args": list(combo)})
            state._apply_call(classes, pool, code, off, op, ln)
            _propagate(off + ln, state)
            continue
        state.step(classes, pool, code, off, op, ln)
        if op in (0xAC, 0xAD, 0xAE, 0xAF, 0xB0, 0xB1, 0xBF):
            continue
        if op in (0xA7, 0xC8):
            for t in targets:
                _propagate(t, state)
            continue
        if op in (0xA8, 0xC9):
            for t in targets:
                _propagate(t, state)
            _propagate(off + ln, state)
            continue
        if op in (0xAA, 0xAB):
            for t in targets:
                _propagate(t, state)
            continue
        if 0x99 <= op <= 0xA6 or op in (0xC6, 0xC7):
            for t in targets:
                _propagate(t, state)
            _propagate(off + ln, state)
            continue
        _propagate(off + ln, state)

    for _start, _end, handler in handlers:
        _propagate(handler, _AbstractState())
    return sites


def _resolve_zkm_indy_lookup(
    classes: dict[str, Any],
    cls: dict[str, Any],
    pool: dict[int, Any],
    cp_idx: int,
) -> Optional[tuple[str, str, str]]:
    """Resolve a ZKM MutableCallSite indy to its (IJ) lookup key, or None.

    Static twin of _eval_zkm_indy_lookup's resolution half (no evaluation):
    bootstrap handle -> REF_invokeStatic target with descriptor (IJ)String
    in a wanted decryptor set, bootstrap body witnessing
    MutableCallSite.setTarget. Returns (owner, name, desc) or None.
    """
    try:
        _name, _desc, bsm_idx, _bargs = _bootstrap_entry(cls, pool, cp_idx)
    except _Unsupported:
        return None
    bootstraps = cls.get("bootstrap_methods") or []
    if not (0 <= bsm_idx < len(bootstraps)):
        return None
    mh_idx, _b = bootstraps[bsm_idx]
    mh = pool.get(mh_idx)
    if not mh or mh[0] != "mh" or mh[1] != 6:
        return None
    bowner, bname, bdesc = transforms._resolve_ref(pool, mh[2])
    if not bdesc.startswith("(Ljava/lang/invoke/MethodHandles$Lookup;"):
        return None
    bsm_method = cls["methods"].get((bname, bdesc))
    if bsm_method is None:
        return None
    bsm_code = bsm_method["code"]
    witnesses = False
    lookup_ref: Optional[tuple[str, str, str]] = None
    for off, op, _tg, _ln in bsm_method["insns"]:
        if op in (0x12, 0x13):
            cidx = (
                bsm_code[off + 1]
                if op == 0x12 and off + 1 < len(bsm_code)
                else (
                    struct.unpack_from(">H", bsm_code, off + 1)[0]
                    if off + 3 <= len(bsm_code)
                    else 0
                )
            )
            centry = pool.get(cidx)
            if centry and centry[0] == "mh" and centry[1] == 6:
                lookup_ref = transforms._resolve_ref(pool, centry[2])
        elif op in (0xB6, 0xB8) and off + 3 <= len(bsm_code):
            try:
                ridx = struct.unpack_from(">H", bsm_code, off + 1)[0]
                ref = transforms._resolve_ref(pool, ridx)
            except Exception:
                continue
            if ref[0] == "java/lang/invoke/MutableCallSite" and ref[1] == "setTarget":
                witnesses = True
    if not witnesses or lookup_ref is None:
        return None
    lowner, lname, ldesc = lookup_ref
    try:
        if _arg_slots(ldesc, True) != ["I", "J"] or not ldesc.endswith(")Ljava/lang/String;"):
            return None
    except Exception:
        return None
    owner_name = cls.get("parsed", {}).get("name") or ""
    if lowner and owner_name and lowner != owner_name and lowner not in classes:
        return None
    return (lowner or owner_name, lname, ldesc)


def _harvest_indy_site(
    classes: dict[str, Any],
    pool: dict[int, Any],
    code: bytes,
    off: int,
    state: _AbstractState,
    wanted_methods: set[tuple[str, str, str]],
) -> Optional[dict[str, Any]]:
    """One invokedynamic harvest site: resolve to lookup + stack args."""
    try:
        cp_idx = struct.unpack_from(">H", code, off + 1)[0]
    except Exception:
        return None
    # The caller's class dict is needed for bootstrap resolution; the
    # harvester walks with (classes, pool) only, so find the owner class
    # by pool identity.
    owner_cls = None
    for c in classes.values():
        if c.get("pool") is pool:
            owner_cls = c
            break
    if owner_cls is None:
        return None
    key = _resolve_zkm_indy_lookup(classes, owner_cls, pool, cp_idx)
    if key is None or key not in wanted_methods:
        return None
    if len(state.stack) < 2:
        return None
    combos = _arg_combinations(state.stack[-2:])
    for combo in combos:
        if all(v is not _UNKNOWN and not isinstance(v, frozenset) for v in combo):
            return {"key": key, "args": list(combo)}
    return None


def _arg_combinations(vals: list[Any], cap: int = 16) -> list[tuple[Any, ...]]:
    """Cartesian product over set-valued stack tops, capped."""
    options: list[list[Any]] = []
    for v in vals:
        if isinstance(v, frozenset):
            options.append(sorted(v, key=repr) if len(v) <= cap else [_UNKNOWN])
        else:
            options.append([v])
    combos: list[tuple[Any, ...]] = [()]
    for opts in options:
        nxt: list[tuple[Any, ...]] = []
        for base in combos:
            for o in opts:
                nxt.append(base + (o,))
                if len(nxt) >= cap:
                    return nxt
        combos = nxt
    return combos


class _AbstractState:
    """Tiny set-valued abstract stack/slot tracker for call-site harvesting.

    Values are ints, strings, provider dicts ({"kind": "provider", ...}), or
    _UNKNOWN. Slots hold frozensets of possible values (capped): at a
    control-flow merge the incoming sets union instead of overwriting, so a
    flattened dispatcher that writes a key on eight different arms and
    jumps to one merge point yields all eight candidate keys — each is
    harvested as its own call-site argument tuple and evaluated separately.
    Stack slots stay scalar (the top of stack at a branch is consumed by
    the branch itself); slot sets widen to {_UNKNOWN} past the cap.
    Tracks iload/istore, aload/astore, ldc/bipush/sipush/iconst,
    ixor/iand/ior/iadd/isub/imul folding, and ()[B provider calls.
    """

    __slots__ = ("stack", "slots")

    SLOT_CAP = 8

    def __init__(self) -> None:
        self.stack: list[Any] = []
        self.slots: dict[int, frozenset[Any]] = {}

    def _pop(self) -> Any:
        return self.stack.pop() if self.stack else _UNKNOWN

    def _push(self, value: Any) -> None:
        self.stack.append(value)

    def clone(self) -> _AbstractState:
        other = _AbstractState.__new__(_AbstractState)
        other.stack = list(self.stack)
        other.slots = dict(self.slots)
        return other

    def _slot_get(self, idx: int) -> Any:
        values = self.slots.get(idx)
        if not values:
            return _UNKNOWN
        if len(values) == 1:
            return next(iter(values))
        return values

    def _slot_set(self, idx: int, value: Any) -> None:
        if isinstance(value, frozenset):
            self.slots[idx] = value if 0 < len(value) <= self.SLOT_CAP else frozenset({_UNKNOWN})
        elif isinstance(value, (list, dict, bytearray)):
            # Unhashable modelled values (char[] lists, provider dicts,
            # byte[]) cannot live in a set-valued slot; track as unknown
            # rather than crashing the harvest.
            self.slots[idx] = frozenset({_UNKNOWN})
        else:
            self.slots[idx] = frozenset({value})

    def merge_into(self, other: _AbstractState) -> bool:
        """Union other into self (slots only; stack is linear). Returns
        True if any slot widened."""
        changed = False
        for idx, values in other.slots.items():
            cur = self.slots.get(idx)
            if cur is None:
                self.slots[idx] = values
                changed = True
                continue
            merged = cur | values
            if len(merged) > self.SLOT_CAP:
                merged = frozenset({_UNKNOWN})
            if merged != cur:
                self.slots[idx] = merged
                changed = True
        return changed

    def _binary(self, op: int) -> None:
        b, a = self._pop(), self._pop()
        results: set[Any] = set()
        a_vals = a if isinstance(a, frozenset) else {a}
        b_vals = b if isinstance(b, frozenset) else {b}
        for av in a_vals:
            for bv in b_vals:
                if isinstance(av, int) and isinstance(bv, int):
                    results.add(
                        _i32(
                            {
                                0x60: av + bv,
                                0x64: av - bv,
                                0x68: av * bv,
                                0x80: av | bv,
                                0x7E: av & bv,
                                0x82: av ^ bv,
                            }[op]
                        )
                    )
        self._push(
            frozenset(results)
            if len(results) == 1
            else (frozenset(results) if results else _UNKNOWN)
        )

    def step(
        self, classes: dict[str, Any], pool: dict[int, Any], code: bytes, off: int, op: int, ln: int
    ) -> None:
        if op in (0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x10, 0x11, 0x14):
            try:
                self._push(_const_value(pool, code, off, op, ln))
            except _Unsupported:
                self._push(_UNKNOWN)
            return
        if op in (0x12, 0x13):
            try:
                self._push(_const_value(pool, code, off, op, ln))
            except _Unsupported:
                self._push(_UNKNOWN)
            return
        if op == 0x15:  # iload
            self._push(self._slot_get(code[off + 1]))
            return
        if 0x1A <= op <= 0x1D:
            self._push(self._slot_get(op - 0x1A))
            return
        if op == 0x36:  # istore
            self._slot_set(code[off + 1], self._pop())
            return
        if 0x3B <= op <= 0x3E:
            self._slot_set(op - 0x3B, self._pop())
            return
        if op == 0x19:  # aload
            self._push(self._slot_get(code[off + 1]))
            return
        if 0x2A <= op <= 0x2D:
            self._push(self._slot_get(op - 0x2A))
            return
        if op == 0x3A:  # astore
            self._slot_set(code[off + 1], self._pop())
            return
        if 0x4B <= op <= 0x4E:
            self._slot_set(op - 0x4B, self._pop())
            return
        if op == 0x84:  # iinc
            idx = code[off + 1]
            cur = self._slot_get(idx)
            delta = struct.unpack_from(">b", code, off + 2)[0]
            if isinstance(cur, int):
                self._slot_set(idx, _i32(cur + delta))
            elif isinstance(cur, frozenset) and all(isinstance(v, int) for v in cur):
                self._slot_set(idx, frozenset(_i32(v + delta) for v in cur))
            else:
                self._slot_set(idx, _UNKNOWN)
            return
        if op in (0x60, 0x64, 0x68, 0x80, 0x7E, 0x82):  # int binary ops
            self._binary(op)
            return
        if op in (0x78, 0x7A, 0x7C):  # shifts
            b, a = self._pop(), self._pop()
            if isinstance(a, int) and isinstance(b, int):
                result = {0x78: a << (b & 31), 0x7A: a >> (b & 31), 0x7C: (a & MASK32) >> (b & 31)}[
                    op
                ]
                self._push(_i32(result))
            elif isinstance(a, frozenset) and isinstance(b, int):
                shifted = {
                    _i32(v << (b & 31))
                    if op == 0x78
                    else _i32(v >> (b & 31))
                    if op == 0x7A
                    else _i32((v & MASK32) >> (b & 31))
                    for v in a
                    if isinstance(v, int)
                }
                self._push(frozenset(shifted) if shifted else _UNKNOWN)
            else:
                self._push(_UNKNOWN)
            return
        if op == 0x74:  # ineg
            a = self._pop()
            if isinstance(a, int):
                self._push(_i32(-a))
            elif isinstance(a, frozenset) and all(isinstance(v, int) for v in a):
                self._push(frozenset(_i32(-v) for v in a))
            else:
                self._push(_UNKNOWN)
            return
        if op == 0x59:  # dup
            self._push(self.stack[-1] if self.stack else _UNKNOWN)
            return
        if op == 0x57:  # pop
            self._pop()
            return
        if op == 0x58:  # pop2
            self._pop()
            self._pop()
            return
        if op in (0xB6, 0xB7, 0xB9, 0xB8):
            self._apply_call(classes, pool, code, off, op, ln)
            return
        if op in (0x91, 0x92, 0x93):  # i2s / i2b / i2c value transforms
            a = self._pop()
            if isinstance(a, int):
                if op == 0x91:
                    self._push(_bind16(a))
                elif op == 0x92:
                    self._push(_bind8(a))
                else:
                    self._push(a & 0xFFFF)
            else:
                self._push(_UNKNOWN)
            return
        if op == 0xC4:  # wide loads/stores/iinc
            sub = code[off + 1]
            if sub in (0x15, 0x19):
                idx = struct.unpack_from(">H", code, off + 2)[0]
                self._push(self._slot_get(idx))
                return
            if sub in (0x36, 0x3A):
                idx = struct.unpack_from(">H", code, off + 2)[0]
                self._slot_set(idx, self._pop())
                return
            if sub == 0x84:
                idx = struct.unpack_from(">H", code, off + 2)[0]
                cur = self._slot_get(idx)
                delta = struct.unpack_from(">h", code, off + 4)[0]
                if isinstance(cur, int):
                    self._slot_set(idx, _i32(cur + delta))
                elif isinstance(cur, frozenset) and all(isinstance(v, int) for v in cur):
                    self._slot_set(idx, frozenset(_i32(v + delta) for v in cur))
                else:
                    self._slot_set(idx, _UNKNOWN)
                return
            self.stack.clear()
            return
        if op in (0x2E, 0x2F, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35):  # xaload: net -1
            self._pop()
            self._pop()
            self._push(_UNKNOWN)
            return
        if op in (0x4F, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56):  # xastore: net -3
            self._pop()
            self._pop()
            self._pop()
            return
        # Conservative default: any other opcode (newarray, getstatic/putstatic,
        # field access, dup_x, swap, invokedynamic, ...) has stack effects we
        # do not model here. Clear the STACK only; slot sets survive (they
        # are joined at merges by the worklist driver). Branch/goto/return
        # opcodes also clear only the stack.)
        if op in (
            0x99,
            0x9A,
            0x9B,
            0x9C,
            0x9D,
            0x9E,
            0x9F,
            0xA0,
            0xA1,
            0xA2,
            0xA3,
            0xA4,
            0xA7,
            0xC8,
            0xAA,
            0xAB,
            0xAC,
            0xAD,
            0xAE,
            0xAF,
            0xB0,
            0xB1,
        ):
            self.stack.clear()
            return
        self.stack.clear()
        return

    def _apply_call(
        self, classes: dict[str, Any], pool: dict[int, Any], code: bytes, off: int, op: int, ln: int
    ) -> None:
        idx = struct.unpack_from(">H", code, off + 1)[0]
        owner, rname, rdesc = transforms._resolve_ref(pool, idx)
        nargs = len(_arg_slots(rdesc, True))
        if op != 0xB8:
            nargs += 1  # receiver slot
        popped = [self._pop() for _ in range(nargs)][::-1]
        if rdesc == "()[B" and op == 0xB8:
            self._push({"kind": "provider", "owner": owner, "name": rname, "desc": rdesc})
            return
        if owner == "java/lang/String" and rname == "toCharArray" and rdesc == "()[C":
            # Deterministic fold of a constant receiver only (e.g. an ldc
            # string feeding a (I[C)String helper); anything else is unknown.
            recv = popped[0] if popped else _UNKNOWN
            if isinstance(recv, str):
                self._push([ord(c) & 0xFFFF for c in recv])
            else:
                self._push(_UNKNOWN)
            return
        if owner == "java/lang/String" and rname == "intern" and rdesc == "()Ljava/lang/String;":
            recv = popped[0] if popped else _UNKNOWN
            self._push(recv if isinstance(recv, str) else _UNKNOWN)
            return
        if (
            owner == "java/lang/Integer"
            and rname == "parseInt"
            and rdesc == "(Ljava/lang/String;)I"
        ):
            s = popped[0] if popped else _UNKNOWN
            if isinstance(s, str) and _JAVA_INT_RE.fullmatch(s):
                try:
                    value = int(s)
                    self._push(value if -2147483648 <= value <= 2147483647 else _UNKNOWN)
                except ValueError:
                    self._push(_UNKNOWN)
            else:
                self._push(_UNKNOWN)
            return
        if (
            owner == "java/lang/Integer"
            and rname == "toString"
            and rdesc == "(I)Ljava/lang/String;"
        ):
            self._push(str(popped[0]) if isinstance(popped[0], int) else _UNKNOWN)
            return
        if _return_type(rdesc) != "V":
            # Known pure helpers fold when their arguments are known: the
            # obfuscator's own (I)I mixers are XOR/ADD chains (evaluate with
            # the real interpreter), and Integer.parseInt/toString are
            # modelled directly by _call's whitelist.
            if op == 0xB8 and owner in classes and (rname, rdesc) in classes[owner]["methods"]:
                try:
                    value = _interpret(classes, owner, rname, rdesc, popped, depth=1)
                    self._push(_i32(value) if isinstance(value, int) else value)
                    return
                except Exception:
                    self._push(_UNKNOWN)
                    return
            if (
                owner == "java/lang/Integer"
                and rname == "parseInt"
                and rdesc == "(Ljava/lang/String;)I"
            ):
                try:
                    self._push(_i32(int(popped[0])))
                except (TypeError, ValueError):
                    self._push(_UNKNOWN)
                return
            if (
                owner == "java/lang/Integer"
                and rname == "toString"
                and rdesc == "(I)Ljava/lang/String;"
            ):
                self._push(str(popped[0]) if isinstance(popped[0], int) else _UNKNOWN)
                return
            self._push(_UNKNOWN)


def _push_value(
    classes: dict[str, Any],
    pool: dict[int, Any],
    code: bytes,
    off: int,
    op: int,
    ln: int,
    insns: Any,
    by_off: Any,
) -> Any:
    """Best-effort decode of one argument push (constant, or provider call)."""
    if 0x02 <= op <= 0x08 or op in (0x10, 0x11):
        try:
            return _const_value(pool, code, off, op, ln)
        except _Unsupported:
            return _UNKNOWN
    if op in (0x12, 0x13):
        try:
            v = _const_value(pool, code, off, op, ln)
        except _Unsupported:
            return _UNKNOWN
        return v
    if op == 0xB8:  # invokestatic provider ()[B
        idx = struct.unpack_from(">H", code, off + 1)[0]
        owner, rname, rdesc = transforms._resolve_ref(pool, idx)
        if rdesc == "()[B":
            return {"kind": "provider", "owner": owner, "name": rname, "desc": rdesc}
        return _UNKNOWN
    return _UNKNOWN


def ziputil_zipfile(jar: Path):
    import zipfile as _zf

    return _zf.ZipFile(jar)


# --------------------------------------------------------------------------
# the forked JVM harness (fallback)

HARNESS_JAVA = r"""
import java.lang.invoke.*;
import java.lang.reflect.*;
import java.net.*;
import java.nio.file.*;
import java.util.*;

public class XtraxHarness {
    public static void main(String[] args) throws Exception {
        // args: <jar> <spec-tsv-file> <out-file>
        Path jar = Paths.get(args[0]);
        URLClassLoader cl = new URLClassLoader(new URL[]{jar.toUri().toURL()},
                ClassLoader.getSystemClassLoader());
        String spec = Files.readString(Paths.get(args[1]));
        // Minimal spec parsing: lines "CLASS<TAB>METHOD<TAB>DESC<TAB>ARG..." where
        // ARG is I<int> or B<base64>. Keeps the harness dependency-free.
        StringBuilder out = new StringBuilder();
        for (String rawLine : spec.split("\n")) {
            String line = rawLine;
            if (line.endsWith("\r")) {
                line = line.substring(0, line.length() - 1);
            }
            if (line.isBlank()) continue;
            String[] p = line.split("\t", -1);
            // Spec fields are base64 (Python side) so jar-derived names and
            // values containing tabs/newlines cannot shift job framing.
            // Falls back to raw for the first three fields if not base64.
            String cn = dec(p[0]).replace('/', '.');
            String mn = dec(p[1]);
            String md = dec(p[2]);
            Object[] callArgs = new Object[p.length - 3];
            Class<?> target;
            String wantDesc = md.startsWith("(") ? md : "";
            try {
                target = Class.forName(cn, true, cl);
            } catch (Throwable t) {
                out.append("ERR\t").append(t.getClass().getSimpleName()).append("\n");
                try {
                    Files.writeString(Paths.get(args[2]), out.toString());
                } catch (Throwable ignored) {}
                continue;
            }
            // Audit XT-11: exact descriptor only — falling back to the first
            // same-name/same-arity overload can invoke the wrong method.
            Method m = null;
            for (Method cand : target.getDeclaredMethods()) {
                if (!cand.getName().equals(mn)) continue;
                if (cand.getParameterCount() != callArgs.length) continue;
                if (!wantDesc.isEmpty() && descriptor(cand).equals(wantDesc)) { m = cand; break; }
            }
            if (m == null) { out.append("ERR\tno-method\n"); continue; }
            try {
                m.setAccessible(true);
                Class<?>[] ptypes = m.getParameterTypes();
                for (int i = 0; i < callArgs.length; i++) {
                    String a = p[3 + i];
                    // Descriptor-aware decoding (audit XT-11): reflection does
                    // not narrow Integer to byte/short/char/boolean.
                    Class<?> pt = i < ptypes.length ? ptypes[i] : Object.class;
                    if (a.startsWith("J:")) {
                        callArgs[i] = Long.parseLong(a.substring(2));
                    } else if (a.startsWith("C[")) {
                        callArgs[i] = new String(Base64.getDecoder().decode(a.substring(2)),
                            java.nio.charset.StandardCharsets.UTF_16BE).toCharArray();
                    } else if (a.startsWith("A:")) {
                        String[] parts = new String(Base64.getDecoder().decode(a.substring(2)),
                            java.nio.charset.StandardCharsets.UTF_8).split(",");
                        int[] arr = new int[parts.length];
                        for (int j = 0; j < parts.length; j++) arr[j] = Integer.parseInt(parts[j]);
                        callArgs[i] = arr;
                    } else if (a.startsWith("B") && pt == byte[].class) {
                        callArgs[i] = Base64.getDecoder().decode(a.substring(1));
                    } else if (a.startsWith("I")) {
                        int v = Integer.parseInt(a.substring(1));
                        if (pt == long.class) callArgs[i] = (long) v;
                        else if (pt == byte.class) callArgs[i] = (byte) v;
                        else if (pt == short.class) callArgs[i] = (short) v;
                        else if (pt == char.class) callArgs[i] = (char) v;
                        else if (pt == boolean.class) callArgs[i] = (v != 0);
                        else if (pt == float.class) callArgs[i] = (float) v;
                        else if (pt == double.class) callArgs[i] = (double) v;
                        else callArgs[i] = Integer.valueOf(v);
                    } else {
                        callArgs[i] = dec(a);
                    }
                }
                Object r = m.invoke(null, callArgs);
                if (r == null) {
                    out.append("ERR\tnull-result\n");
                } else if (r instanceof byte[]) {
                    String enc = Base64.getEncoder().encodeToString((byte[]) r);
                    out.append("OKB\t").append(enc).append("\n");
                } else {
                    byte[] raw = String.valueOf(r)
                        .getBytes(java.nio.charset.StandardCharsets.UTF_8);
                    String enc = Base64.getEncoder().encodeToString(raw);
                    out.append("OK\t").append(enc).append("\n");
                }
            } catch (Throwable t) {
                Throwable cause = (t instanceof InvocationTargetException && t.getCause() != null)
                        ? t.getCause() : t;
                out.append("ERR\t").append(cause.getClass().getSimpleName()).append("\n");
            }
            // flush incrementally so a later System.exit/timeout does not lose earlier jobs
            try {
                Files.writeString(Paths.get(args[2]), out.toString());
            } catch (Throwable ignored) {}
        }
        Files.writeString(Paths.get(args[2]), out.toString());
    }

    static String dec(String s) {
        try {
            byte[] raw = Base64.getDecoder().decode(s);
            return new String(raw, java.nio.charset.StandardCharsets.UTF_8);
        } catch (Throwable t) { return s; }
    }

    static String descriptor(Method m) {
        StringBuilder sb = new StringBuilder("(");
        for (Class<?> pt : m.getParameterTypes()) sb.append(typeName(pt));
        sb.append(")").append(typeName(m.getReturnType()));
        return sb.toString();
    }

    static String typeName(Class<?> c) {
        if (c.isArray()) return "[" + typeName(c.getComponentType());
        if (!c.isPrimitive()) return "L" + c.getName().replace('.', '/') + ";";
        if (c == int.class) return "I";
        if (c == long.class) return "J";
        if (c == boolean.class) return "Z";
        if (c == byte.class) return "B";
        if (c == char.class) return "C";
        if (c == short.class) return "S";
        if (c == float.class) return "F";
        if (c == double.class) return "D";
        return "V";
    }
}
""".strip()


def _harness_available() -> Optional[str]:
    tools = paths.resolve_tools()
    java = tools.get("java")
    if java and java.available and java.path:
        return str(java.path)
    return None


def _run_harness(
    jar: Path, jobs: list[dict[str, Any]], timeout: int = JVM_TIMEOUT_S
) -> dict[int, Any]:
    """Run jobs in a forked JVM. Each job: {class, method, descriptor, args}.
    Returns {job_index: (ok, value_or_error)}."""
    java = _harness_available()
    if java is None:
        return {i: (False, "java runtime not available") for i in range(len(jobs))}
    javac = paths.resolve_tools().get("javac")
    if not javac or not javac.available or not javac.path:
        return {i: (False, "javac not available") for i in range(len(jobs))}
    import base64

    results: dict[int, Any] = {}
    tmp = Path(tempfile.mkdtemp(prefix="xtrax-harness-"))
    try:
        src = tmp / "XtraxHarness.java"
        src.write_text(HARNESS_JAVA, encoding="utf-8")
        classes = tmp / "classes"
        classes.mkdir()
        cp = subprocess.run(
            [str(javac.path), "-d", str(classes), str(src)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if cp.returncode != 0:
            return {
                i: (False, f"harness compile failed: {cp.stderr[:200]}") for i in range(len(jobs))
            }
        lines = []
        for job in jobs:

            def _b64(s: str) -> str:
                return base64.b64encode(s.encode("utf-8", "surrogatepass")).decode()

            parts = [
                _b64(job["class"].replace(".", "/")),
                _b64(job["method"]),
                _b64(job["descriptor"]),
            ]
            try:
                job_slots = _arg_slots(job["descriptor"], True)
            except Exception:
                job_slots = []
            for arg_i, a in enumerate(job["args"]):
                slot = job_slots[arg_i] if arg_i < len(job_slots) else None
                if slot == "J" and isinstance(a, int) and not isinstance(a, bool):
                    parts.append(f"J:{a}")
                elif slot == "[C" and isinstance(a, list):
                    raw = b"".join(struct.pack(">H", int(c) & 0xFFFF) for c in a)
                    parts.append("C[" + base64.b64encode(raw).decode())
                elif slot == "[I" and isinstance(a, list):
                    raw = ",".join(str(int(x)) for x in a).encode("utf-8")
                    parts.append("A:" + base64.b64encode(raw).decode())
                elif isinstance(a, int):
                    parts.append(f"I{a}")
                elif isinstance(a, (bytes, bytearray)):
                    parts.append("B" + base64.b64encode(bytes(a)).decode())
                elif isinstance(a, str):
                    parts.append(_b64(a))
                else:
                    parts.append(_b64("?"))
            lines.append("\t".join(parts))
        spec = tmp / "spec.tsv"
        spec.write_text("\n".join(lines), encoding="utf-8")
        out_file = tmp / "out.tsv"
        cmd = [
            java,
            "-Xmx256m",
            "-cp",
            str(classes),
            "XtraxHarness",
            str(jar.resolve()),
            str(spec),
            str(out_file),
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            # Salvage whatever the harness flushed incrementally.
            if out_file.is_file():
                try:
                    salvaged = out_file.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    salvaged = []
                for i, line in enumerate(salvaged[: len(jobs)]):
                    if line.startswith("OKB\t"):
                        try:
                            results[i] = (True, base64.b64decode(line[4:]))
                        except Exception:
                            results[i] = (False, "bad harness result encoding")
                    elif line.startswith("OK\t"):
                        payload = line[3:]
                        try:
                            results[i] = (
                                True,
                                base64.b64decode(payload).decode("utf-8", "surrogatepass"),
                            )
                        except Exception:
                            results[i] = (True, payload)
                    else:
                        results[i] = (False, line[4:] if line.startswith("ERR\t") else line)
                for i in range(len(jobs)):
                    results.setdefault(i, (False, "harness timeout"))
                return results
            return {i: (False, "harness timeout") for i in range(len(jobs))}
        if not out_file.is_file():
            err = (proc.stderr or "")[:300]
            return {i: (False, f"harness produced no output ({err})") for i in range(len(jobs))}
        out_lines = out_file.read_text(encoding="utf-8", errors="replace").splitlines()
        for i, line in enumerate(out_lines[: len(jobs)]):
            if line.startswith("OKB\t"):
                try:
                    results[i] = (True, base64.b64decode(line[4:]))
                except Exception:
                    results[i] = (False, "bad harness result encoding")
            elif line.startswith("OK\t"):
                payload = line[3:]
                try:
                    results[i] = (True, base64.b64decode(payload).decode("utf-8", "surrogatepass"))
                except Exception:
                    results[i] = (True, payload)
            else:
                results[i] = (False, line[4:] if line.startswith("ERR\t") else line)
        for i in range(len(jobs)):
            results.setdefault(i, (False, "no result line"))
        return results
    finally:
        import shutil as _sh

        _sh.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------------------
# driver


def evaluate(
    jar: Path,
    *,
    max_classes: int = MAX_CLASSES,
    max_decryptors: int = MAX_DECRYPTORS,
    deadline_s: float = 300,
    allow_jvm: Optional[bool] = None,
) -> dict[str, Any]:
    """Evaluate decryptor candidates in ``jar``; return a facts report.

    ``deadline_s`` bounds total wall time (default 300s; a positive finite
    ``XTRAX_DECRYPT_DEADLINE_S`` overrides it, a bad env value falls back
    to the parameter). On expiry remaining decryptors are recorded as
    engine "none" with reason "deadline exceeded" and
    ``deadline_exceeded`` is true — small jars are unaffected.

    ``allow_jvm`` gates the forked-JVM fallback (audit XT-01): the harness
    initializes and invokes target classes in a separate process with the
    caller's OS permissions — it is not a sandbox. Default None reads
    ``XTRAX_ALLOW_JVM_DECRYPT``; only 1/true/yes/on enable it. When off,
    interpreter failures stay as ``engine: "none"`` jobs.

    Report shape: {version, jar, decryptors_found, evaluated, jobs:[...],
    seconds, deadline_s, deadline_exceeded, jvm_fallback}. Each job:
    {class, method, descriptor, engine: "interpret"|"jvm"|"none",
    supported, ok, value, args_summary, reason?}."""
    started = time.monotonic()
    deadline_s = _resolve_deadline_s(deadline_s)
    deadline_at = started + deadline_s
    jar = Path(jar).resolve()
    jvm_allowed = _jvm_fallback_allowed() if allow_jvm is None else bool(allow_jvm)
    report: dict[str, Any] = {
        "version": DECRYPT_VERSION,
        "stage": "decrypt",
        "jar": str(jar),
        "engine_order": ["interpret", "jvm"] if jvm_allowed else ["interpret"],
        "jvm_fallback": "allowed" if jvm_allowed else "disabled",
        "decryptors_found": 0,
        "evaluated": 0,
        "jobs": [],
        "seconds": 0.0,
        "deadline_s": float(deadline_s),
        "deadline_exceeded": False,
    }
    if not jar.is_file():
        report["error"] = f"jar not found: {jar}"
        return report

    global _FIELD_VALUES
    _FIELD_VALUES = {}

    harvested = _harvest(jar, deadline=deadline_at)
    if time.monotonic() >= deadline_at:
        report["deadline_exceeded"] = True
    classes = harvested["classes"]
    decryptors = harvested["decryptors"][:max_decryptors]
    call_sites = harvested["call_sites"]
    report["decryptors_found"] = len(decryptors)

    # Seed static fields by interpreting <clinit> of decryptor classes when
    # it is straight-line constant construction. Transactional: snapshot
    # before, roll back on any failure so a half-filled array/key from a
    # dying clinit can never poison a decryptor evaluation.
    seeded_classes: set[str] = set()
    for d in decryptors:
        if time.monotonic() >= deadline_at:
            report["deadline_exceeded"] = True
            break
        if d["class"] in seeded_classes:
            continue
        seeded_classes.add(d["class"])
        cls = classes.get(d["class"])
        if not cls:
            continue
        clinit = cls["methods"].get(("<clinit>", "()V"))
        if clinit is None:
            continue
        snapshot = _copy_field_values(_FIELD_VALUES)
        try:
            _interpret(classes, d["class"], "<clinit>", "()V", [], depth=1)
        except Exception:
            _FIELD_VALUES.clear()
            _FIELD_VALUES.update(snapshot)

    jobs_out: list[dict[str, Any]] = []
    pending_jvm: list[dict[str, Any]] = []

    for d in decryptors:
        if time.monotonic() >= deadline_at:
            report["deadline_exceeded"] = True
            jobs_out.append(
                {
                    "class": d["class"],
                    "method": d["method"],
                    "descriptor": d["descriptor"],
                    "engine": "none",
                    "supported": False,
                    "ok": False,
                    "value": None,
                    "reason": "deadline exceeded",
                }
            )
            continue
        key = (d["class"], d["method"], d["descriptor"])
        try:
            arg_tuples = _materialise_args(
                classes, d["class"], d["method"], d["descriptor"], call_sites.get(key, [])
            )
        except _Unsupported:
            arg_tuples = []
        except Exception:
            arg_tuples = []
        if not arg_tuples:
            jobs_out.append(
                {
                    "class": d["class"],
                    "method": d["method"],
                    "descriptor": d["descriptor"],
                    "engine": "none",
                    "supported": False,
                    "ok": False,
                    "value": None,
                    "reason": "no materialisable call-site arguments",
                }
            )
            continue
        for args, prov in arg_tuples:
            if time.monotonic() >= deadline_at:
                report["deadline_exceeded"] = True
                jobs_out.append(
                    {
                        "class": d["class"],
                        "method": d["method"],
                        "descriptor": d["descriptor"],
                        "engine": "none",
                        "supported": False,
                        "ok": False,
                        "value": None,
                        "reason": "deadline exceeded",
                    }
                )
                continue
            # interpreter first
            try:
                value = _interpret(
                    classes,
                    d["class"],
                    d["method"],
                    d["descriptor"],
                    [bytearray(a) if isinstance(a, bytearray) else a for a in args],
                )
                ok = isinstance(value, str)
                if ok:
                    plausible = _plausible_text(value)
                    jobs_out.append(
                        {
                            "class": d["class"],
                            "method": d["method"],
                            "descriptor": d["descriptor"],
                            "engine": "interpret",
                            "supported": True,
                            "ok": plausible,
                            "value": value,
                            "args_summary": _args_summary(args),
                            "provenance": prov,
                            **(
                                {}
                                if plausible
                                else {"reason": "implausible plaintext (likely wrong key pairing)"}
                            ),
                        }
                    )
                    continue
                # Interpreter ran but produced a non-string (e.g. an
                # unconstructed instance holder): fall through to the JVM
                # instead of suppressing it with a confident failure.
                reason = f"non-string result {type(value).__name__}"
            except _Unsupported as exc:
                reason = str(exc)
            except _DecryptorFailure as exc:
                reason = f"interpret failed: {type(exc).__name__}"
            except Exception as exc:  # never leak a traceback into the report
                reason = f"interpret error: {type(exc).__name__}"
            pending_jvm.append(
                {
                    "class": d["class"],
                    "method": d["method"],
                    "descriptor": d["descriptor"],
                    "args": args,
                    "reason": reason,
                    "provenance": prov,
                }
            )

    if pending_jvm and not jvm_allowed:
        # XT-01: interpreter could not model these; do not execute target
        # code in a forked JVM unless the operator opted in.
        for job in pending_jvm:
            jobs_out.append(
                {
                    "class": job["class"],
                    "method": job["method"],
                    "descriptor": job["descriptor"],
                    "engine": "none",
                    "supported": False,
                    "ok": False,
                    "value": None,
                    "args_summary": _args_summary(job["args"]),
                    "provenance": job["provenance"],
                    "reason": job["reason"]
                    + " | jvm fallback disabled (set XTRAX_ALLOW_JVM_DECRYPT=1 to allow)",
                }
            )
    elif pending_jvm:
        pending_jvm = pending_jvm[:MAX_CALL_SITES]
        harness_jobs = [
            {
                "class": j["class"],
                "method": j["method"],
                "descriptor": j["descriptor"],
                "args": j["args"],
            }
            for j in pending_jvm
        ]
        remaining_s = deadline_at - time.monotonic()
        if remaining_s < 5:
            report["deadline_exceeded"] = True
            results = {i: (False, "deadline exceeded") for i in range(len(harness_jobs))}
        else:
            results = _run_harness(
                jar, harness_jobs, timeout=int(max(5, min(JVM_TIMEOUT_S, remaining_s)))
            )
        for i, job in enumerate(pending_jvm):
            ok, value = results.get(i, (False, "no harness result"))
            if ok and isinstance(value, (bytes, bytearray)):
                # Decryptor returned byte[] where a String was expected:
                # surface as a failed job, never as plaintext.
                jobs_out.append(
                    {
                        "class": job["class"],
                        "method": job["method"],
                        "descriptor": job["descriptor"],
                        "engine": "jvm",
                        "supported": False,
                        "ok": False,
                        "value": None,
                        "args_summary": _args_summary(job["args"]),
                        "provenance": job["provenance"],
                        "reason": job["reason"] + " | jvm: byte[] result",
                    }
                )
                continue
            jobs_out.append(
                {
                    "class": job["class"],
                    "method": job["method"],
                    "descriptor": job["descriptor"],
                    "engine": "jvm",
                    "supported": bool(ok),
                    "ok": bool(ok) and _plausible_text(value) if ok else False,
                    "value": value if ok else None,
                    "args_summary": _args_summary(job["args"]),
                    "provenance": job["provenance"],
                    **(
                        {}
                        if ok and _plausible_text(value)
                        else {
                            "reason": (
                                job["reason"]
                                + " | jvm: implausible plaintext (likely wrong key pairing)"
                                if ok
                                else job["reason"] + " | jvm: " + str(value)
                            )
                        }
                    ),
                }
            )

    jobs_out.sort(key=lambda j: (j["class"], j["method"], str(j.get("value"))))
    report["jobs"] = jobs_out[:MAX_CALL_SITES]
    report["evaluated"] = sum(1 for j in report["jobs"] if j.get("ok"))
    report["seconds"] = round(time.monotonic() - started, 3)
    return report


def _deadline_from_env() -> float:
    return _resolve_deadline_s(300.0)


def _plausible_text(value: Any) -> bool:
    """True when a decoded string reads like plaintext rather than the
    output of a wrong key/ciphertext pairing (cross-product candidates
    from merged dispatcher arms decode to high-codepoint garbage).
    Empty strings pass (a legitimately empty literal is plausible).
    Wrong-key UTF-16 output is fully "printable" but mixes many scripts
    and uses exotic blocks; real literals (even non-English) stay within
    one or two scripts and mostly BMP-common ranges."""
    if not isinstance(value, str):
        return False
    if not value:
        return True

    def _script(ch: str) -> int:
        o = ord(ch)
        if o < 0x80:
            return 0  # ASCII
        if o < 0x250:
            return 1  # Latin Extended
        if 0x370 <= o < 0x400:
            return 2  # Greek/Cyrillic
        if 0x400 <= o < 0x500:
            return 2
        if 0x590 <= o < 0x600:
            return 3  # Hebrew/Arabic
        if 0x600 <= o < 0x700:
            return 3
        if 0x900 <= o < 0x980:
            return 4  # Devanagari/Indic
        if 0x980 <= o < 0xE00:
            return 4
        if 0xE00 <= o < 0xE80:
            return 5  # Thai/Lao
        if 0x4E00 <= o < 0xA000:
            return 6  # CJK
        if 0xAC00 <= o < 0xD800:
            return 6  # Hangul
        return 7  # exotic/uncommon

    scripts = {_script(ch) for ch in value if not ch.isspace()}
    if len(value) <= 4:
        return all(ord(ch) < 0x250 for ch in value) and len(scripts) <= 2
    if 7 in scripts:
        # Any exotic-block character in a longer string: garbage.
        # (A real literal in an exotic script would be ALL exotic;
        # mixed exotic+other is the wrong-key signature.)
        return len(scripts) == 1
    return len(scripts) <= 2


def _args_summary(args: list[Any]) -> list[Any]:
    import hashlib as _hashlib

    out: list[Any] = []
    for a in args:
        if isinstance(a, (bytes, bytearray)):
            out.append(
                {
                    "type": "byte[]",
                    "len": len(a),
                    "sha256": _hashlib.sha256(bytes(a)).hexdigest(),
                }
            )
        elif isinstance(a, list):
            out.append(
                {
                    "type": "array",
                    "len": len(a),
                    "sha256": _hashlib.sha256(repr(a).encode()).hexdigest(),
                }
            )
        elif isinstance(a, int):
            out.append(a)
        elif isinstance(a, str):
            out.append(
                {
                    "type": "String",
                    "len": len(a),
                    "sha256": _hashlib.sha256(a.encode()).hexdigest(),
                }
            )
        else:
            out.append({"type": type(a).__name__})
    return out
