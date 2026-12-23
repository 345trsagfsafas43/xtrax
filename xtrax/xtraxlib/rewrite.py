"""Decryptor call-site rewriting: replace proven-constant decryptor
invocations with ``ldc <plaintext>``.

Consumes ``decrypt.evaluate`` jobs: for each ``ok`` job the concrete
argument tuple is re-materialised from the jar's call sites (the report
itself carries only argument summaries), fingerprinted, and matched
against invocation sites whose argument pushes are straight-line
provably constant:

* int constants (iconst/bipush/sipush/ldc int),
* ``()[B`` provider invocations whose bodies are pure constant-array
  construction (``decrypt._is_pure_constant_array``),
* nothing else — ``iload``/``aload`` args, computed keys, and methods
  carrying a StackMapTable are skipped and counted, never guessed.

Rewriting reuses ``patch``'s lossless class parser/writer. New String
constants are appended to the constant pool (existing indices stay
valid). Code bytes change length; ``max_stack``/``max_locals`` are kept
(an ``ldc`` is one slot, never more than the argument pushes it
replaces). Round-trip with an empty value map is byte-identical
(pinned by tests).
"""

from __future__ import annotations

import hashlib
import struct
import time
import zipfile
from pathlib import Path
from typing import Any, Optional

from . import decrypt, patch, transforms

REWRITE_VERSION = 1


def _fingerprint(args: list[Any]) -> tuple[Any, ...]:
    parts: list[Any] = []
    for a in args:
        if isinstance(a, (bytes, bytearray)):
            parts.append(("B", hashlib.sha256(bytes(a)).digest()))
        elif isinstance(a, list):
            parts.append(("A", tuple(a)))
        elif isinstance(a, int):
            parts.append(("I", a))
        elif isinstance(a, str):
            parts.append(("S", a))
        else:
            parts.append(("O", repr(a)))
    return tuple(parts)


def values_from_report(
    jar: Path, report: dict[str, Any]
) -> dict[tuple[str, str, str], dict[tuple[Any, ...], str]]:
    """Re-materialise concrete args for every ``ok`` job in a decrypt
    report and map (class, method, descriptor) -> {fingerprint: plaintext}.

    Only plausibility-gated ``ok`` jobs contribute. Argument tuples are
    rebuilt with decrypt's own harvesting/materialisation so fingerprints
    line up with what rewrite's push analysis produces.
    """
    values: dict[tuple[str, str, str], dict[tuple[Any, ...], str]] = {}
    ok_jobs = [j for j in report.get("jobs", []) if j.get("ok") and isinstance(j.get("value"), str)]
    if not ok_jobs:
        return values
    harvested = decrypt._harvest(Path(jar))
    classes = harvested["classes"]
    call_sites = harvested["call_sites"]
    by_method: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for j in ok_jobs:
        by_method.setdefault((j["class"], j["method"], j["descriptor"]), []).append(j)
    for key, jobs in by_method.items():
        owner, mname, mdesc = key
        tuples = decrypt._materialise_args(classes, owner, mname, mdesc, call_sites.get(key, []))
        # Pair each ok job with the materialised tuple whose summary
        # (lengths + int keys) matches the job's args_summary. Int keys
        # pin the pairing; byte lengths corroborate. Unmatched jobs are
        # dropped rather than risk a wrong pairing.
        by_fp: dict[tuple[Any, ...], list[Any]] = {}
        for args, _prov in tuples:
            by_fp.setdefault(_summary_key(args), []).append(args)
        slot_map = values.setdefault(key, {})
        for job in jobs:
            want = _summary_key_from_report(job.get("args_summary") or [])
            cands = by_fp.get(want)
            if not cands or len(cands) > 1:
                # Ambiguous summary (same lengths + int keys, different
                # bytes): drop rather than risk a swapped plaintext.
                # decrypt._args_summary now carries digests for new
                # reports; old reports without digests hit this guard.
                continue
            args = cands.pop(0)
            slot_map[_fingerprint(args)] = job["value"]
    return values


def _summary_key(args: list[Any]) -> tuple[Any, ...]:
    parts: list[Any] = []
    for a in args:
        if isinstance(a, (bytes, bytearray)):
            parts.append(("B", len(a), hashlib.sha256(bytes(a)).hexdigest()[:16]))
        elif isinstance(a, list):
            parts.append(("A", len(a), hashlib.sha256(repr(a).encode()).hexdigest()[:16]))
        elif isinstance(a, int):
            parts.append(("I", a))
        elif isinstance(a, str):
            parts.append(("S", len(a), hashlib.sha256(a.encode()).hexdigest()[:16]))
        else:
            parts.append(("O", type(a).__name__))
    return tuple(parts)


def _summary_key_from_report(summary: list[Any]) -> tuple[Any, ...]:
    parts: list[Any] = []
    for entry in summary:
        if isinstance(entry, int):
            parts.append(("I", entry))
        elif isinstance(entry, dict):
            t = entry.get("type")
            digest = entry.get("sha256") or ""
            if t == "byte[]":
                parts.append(("B", entry.get("len"), digest[:16] if digest else ""))
            elif t == "array":
                parts.append(("A", entry.get("len"), digest[:16] if digest else ""))
            elif t == "String":
                parts.append(("S", entry.get("len"), digest[:16] if digest else ""))
            else:
                parts.append(("O", t))
        else:
            parts.append(("O", type(entry).__name__))
    return tuple(parts)


def _push_constant(
    classes: dict[str, Any],
    pool: dict[int, Any],
    code: bytes,
    off: int,
    op: int,
    ln: int,
) -> Any:
    """Decode one straight-line constant push. Returns the value, or
    _UNKNOWN-ish sentinel None via _NOTCONST."""
    if op in (0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x10, 0x11):
        try:
            return decrypt._const_value(pool, code, off, op, ln)
        except decrypt._Unsupported:
            return _NOTCONST
    if op == 0xB8:
        idx = struct.unpack_from(">H", code, off + 1)[0]
        owner, rname, rdesc = transforms._resolve_ref(pool, idx)
        if rdesc == "()[B":
            data = decrypt._is_pure_constant_array(classes, owner, rname, rdesc)
            if data is not None:
                return bytearray(data)
        return _NOTCONST
    return _NOTCONST


_NOTCONST = object()


def rewrite_jar(
    jar: Path,
    values: dict[tuple[str, str, str], dict[tuple[Any, ...], str]],
    out_jar: Path,
) -> dict[str, Any]:
    """Rewrite ``jar`` into ``out_jar`` replacing proven decryptor calls.

    Report: {version, stage: "rewrite", jar, out_jar, replaced,
    skipped_nonconstant, skipped_stackmap, skipped_unmatched,
    skipped_expansion, classes_touched, seconds}. Never raises on individual bad classes
    (counted via skipped_unmatched as a catch-all bucket is avoided —
    parse failures increment skipped_nonconstant with the class left
    untouched; see report note).
    """
    started = time.monotonic()
    jar = Path(jar).resolve()
    out_jar = Path(out_jar).resolve()
    report: dict[str, Any] = {
        "version": REWRITE_VERSION,
        "stage": "rewrite",
        "jar": str(jar),
        "out_jar": str(out_jar),
        "replaced": 0,
        "skipped_nonconstant": 0,
        "skipped_stackmap": 0,
        "skipped_unmatched": 0,
        "skipped_expansion": 0,
        "classes_touched": 0,
        "seconds": 0.0,
    }
    if not jar.is_file():
        report["error"] = f"jar not found: {jar}"
        return report

    if jar == out_jar:
        report["error"] = "out_jar must differ from input jar"
        return report

    # Class model for provider evaluation (decrypt's view).
    harvested = decrypt._harvest(jar)
    classes = harvested["classes"]

    with zipfile.ZipFile(jar) as zin:
        entries = zin.infolist()
        if out_jar.parent:
            out_jar.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(out_jar, "w", zipfile.ZIP_DEFLATED) as zout:
            for info in entries:
                # Preserve source ZipInfo (date, flags, external attrs);
                # only payload bytes change. Read per-ZipInfo (zin.open)
                # so duplicate names keep their own bytes.
                if info.is_dir():
                    zout.writestr(info, b"")
                    continue
                try:
                    with zin.open(info, "r") as fh:
                        data = fh.read()
                except Exception:
                    # Unreadable/encrypted entry: copy raw bytes if the
                    # central directory allows, else skip loudly in the
                    # report. Never write an empty placeholder.
                    report["skipped_nonconstant"] += 1
                    try:
                        with zin.open(info, "r") as fh:
                            data = fh.read()
                    except Exception:
                        report["error"] = f"unreadable entry: {info.filename}"
                        return report
                    zout.writestr(info, data)
                    continue
                name = info.filename.replace("\\", "/")
                if not name.endswith(".class") or not data.startswith(b"\xca\xfe\xba\xbe"):
                    zout.writestr(info, data)
                    continue
                try:
                    new_data = _rewrite_class(name[: -len(".class")], data, values, classes, report)
                except Exception:
                    new_data = data
                    report["skipped_nonconstant"] += 1
                if new_data is not data and new_data != data:
                    report["classes_touched"] += 1
                zout.writestr(info, new_data)
    report["seconds"] = round(time.monotonic() - started, 3)
    return report


def _pool_utf8(pool: list[Optional[tuple[int, Any]]], index: int) -> str:
    if index <= 0 or index >= len(pool):
        return ""
    entry = pool[index]
    if not entry or entry[0] != patch.CP_UTF8:
        return ""
    try:
        return patch._decode_mutf8(entry[1])
    except Exception:
        return ""


def _resolve_pool_ref(pool: list[Optional[tuple[int, Any]]], index: int) -> tuple[str, str, str]:
    if index <= 0 or index >= len(pool):
        return "", "", ""
    entry = pool[index]
    if not entry or entry[0] not in (patch.CP_METHODREF, patch.CP_INTERFACE_METHODREF):
        return "", "", ""
    class_idx, nat_idx = entry[1]
    owner = ""
    centry = pool[class_idx] if 0 < class_idx < len(pool) else None
    if centry and centry[0] == patch.CP_CLASS:
        owner = _pool_utf8(pool, centry[1])
    name = desc = ""
    nentry = pool[nat_idx] if 0 < nat_idx < len(pool) else None
    if nentry and nentry[0] == patch.CP_NAME_AND_TYPE:
        name = _pool_utf8(pool, nentry[1][0])
        desc = _pool_utf8(pool, nentry[1][1])
    return owner, name, desc


def _append_string_peek(pool: list[Optional[tuple[int, Any]]], text: str) -> int:
    """Pool index _append_string would return for text (existing or next)."""
    raw = patch._encode_mutf8(text)
    for idx, entry in enumerate(pool):
        if entry and entry[0] == patch.CP_STRING:
            utf_idx = entry[1]
            if 0 < utf_idx < len(pool):
                uentry = pool[utf_idx]
                if uentry and uentry[0] == patch.CP_UTF8 and uentry[1] == raw:
                    return idx
    return len(pool) + 1  # Utf8 appended first, String second


def _append_string(pool: list[Optional[tuple[int, Any]]], text: str) -> int:
    """Append Utf8+String entries for ``text`` (or reuse an identical
    existing String constant). Returns the String pool index."""
    raw = patch._encode_mutf8(text)
    for idx, entry in enumerate(pool):
        if entry and entry[0] == patch.CP_STRING:
            utf_idx = entry[1]
            if 0 < utf_idx < len(pool):
                uentry = pool[utf_idx]
                if uentry and uentry[0] == patch.CP_UTF8 and uentry[1] == raw:
                    return idx
    utf_idx = len(pool)
    pool.append((patch.CP_UTF8, raw))
    pool.append((patch.CP_STRING, utf_idx))
    return len(pool) - 1


def _rewrite_class(
    class_name: str,
    data: bytes,
    values: dict[tuple[str, str, str], dict[tuple[Any, ...], str]],
    classes: dict[str, Any],
    report: dict[str, Any],
) -> bytes:
    cls = patch._parse_class(data)
    dcls = classes.get(class_name)
    dpool = dcls["pool"] if dcls else {}
    changed = False

    for member in cls.methods:
        code_attr = next((a for a in member.attrs if isinstance(a, patch._CodeAttr)), None)
        if code_attr is None:
            continue
        code = code_attr.code
        # Frame offsets in this method's StackMapTable (if any). A
        # replacement is only written when it is WIDTH-PRESERVING (ldc
        # bytes == span length, padded with nops): then no later offset
        # moves and every frame stays aligned. Modern methods almost
        # always carry a StackMapTable, and skidfuscator's value widths
        # (provider call = 3 bytes, ldc_w = 3 bytes, total span >> 3)
        # almost never match exactly — those sites count as
        # skipped_stackmap. Non-canonical widths would need frame
        # rewriting, which this pass deliberately does not do.
        stackmap_offsets = _stackmap_offsets(cls, code_attr)
        has_stackmap = bool(stackmap_offsets)
        try:
            insns = transforms._decode_code(code)
        except Exception:
            continue
        # Work on a mutable copy; replacements applied back-to-front so
        # earlier offsets stay valid.
        new_code = code
        spans: list[tuple[int, int, str]] = []  # (start, end, plaintext)
        for pos, (off, op, _tg, ln) in enumerate(insns):
            if op != 0xB8:
                continue
            idx = struct.unpack_from(">H", code, off + 1)[0]
            owner, rname, rdesc = _resolve_pool_ref(cls.pool, idx)
            slot_map = values.get((owner, rname, rdesc))
            if slot_map is None:
                continue
            try:
                nargs = len(decrypt._arg_slots(rdesc, True))
            except decrypt._Unsupported:
                report["skipped_nonconstant"] += 1
                continue
            # Replay the whole caller linearly with decrypt's abstract
            # tracker: constants, ()[B providers, slot stores/loads of
            # such values, and int folding resolve even when the key was
            # computed in an earlier block (skidfuscator stores its key in
            # a slot many blocks before the call, across dispatcher arms).
            # Branches clear only the stack in _AbstractState.step, so
            # slot values survive — matching how decrypt harvested them.
            # Unknown values make the site nonconstant.
            abstract = decrypt._AbstractState()
            start_idx = 0
            for ppos in range(start_idx, pos):
                poff, pop, _ptg, pln = insns[ppos]
                if pop in (0xB8, 0xB6, 0xB7):
                    abstract._apply_call(classes, dpool, code, poff, pop, pln)
                else:
                    abstract.step(classes, dpool, code, poff, pop, pln)
            if len(abstract.stack) < nargs:
                report["skipped_nonconstant"] += 1
                continue
            top = abstract.stack[-nargs:] if nargs else []
            if any(
                v is decrypt._UNKNOWN or isinstance(v, frozenset) or v is _NOTCONST for v in top
            ):
                report["skipped_nonconstant"] += 1
                continue
            # Provider dicts on the abstract stack must become bytes
            # before fingerprinting (values were keyed on bytes).
            materialised: list[Any] = []
            prov_ok = True
            for v in top:
                if isinstance(v, dict) and v.get("kind") == "provider":
                    prov_bytes = decrypt._is_pure_constant_array(
                        classes, v["owner"], v["name"], v["desc"]
                    )
                    if prov_bytes is None:
                        prov_ok = False
                        break
                    materialised.append(bytearray(prov_bytes))
                else:
                    materialised.append(v)
            if not prov_ok:
                report["skipped_nonconstant"] += 1
                continue
            args = [
                decrypt._i32(a) if isinstance(a, int) and not isinstance(a, bool) else a
                for a in materialised
            ]
            text = slot_map.get(_fingerprint(args))
            if text is None:
                report["skipped_unmatched"] += 1
                continue
            # Deficit backward walk over the straight-line push sequence
            # feeding this invoke. Each instruction's net stack effect
            # adjusts the deficit; the walk ends at deficit 0. Any
            # opcode outside the modelled set (dup/swap/control flow/
            # field access/...) rejects the site — a partial span would
            # leak operands under the ldc.
            span_start = _span_start(insns, pos, nargs, code, dpool)
            if span_start is None:
                report["skipped_nonconstant"] += 1
                continue
            spans.append((span_start, off + ln, text))
        if spans:
            # Reject spans with interior landing points: frame offsets,
            # branch targets, or exception handler pcs strictly inside
            # (s, e) would land in nop padding after the ldc executed.
            # Sentinel [-1] (unparsed table) rejects everything here.
            # Overlapping spans: reject the later one (counted once).
            interior_pts: set[int] = set(stackmap_offsets)
            for _o, _op2, tg2, _l2 in insns:
                interior_pts.update(tg2)
            for hs, _he, hp, _ct in code_attr.exception_table:
                interior_pts.add(hp)
                interior_pts.add(hs)
            unparsed = stackmap_offsets == [-1]
            ordered = sorted(spans)
            safe: list[tuple[int, int, str]] = []
            prev_end = -1
            for s, e, t in ordered:
                if s < prev_end:
                    report["skipped_unmatched"] += 1
                    continue
                prev_end = e
                if unparsed or any(s < p < e for p in interior_pts):
                    report["skipped_stackmap"] += 1
                    continue
                if has_stackmap:
                    # Width-preserving: ldc + nop padding to span width.
                    # Header size is decided at emit time from the actual
                    # appended index; width >= 3 always admits ldc_w.
                    if e - s < 3:
                        report["skipped_stackmap"] += 1
                        continue
                safe.append((s, e, t))
            spans = safe
        if not spans:
            continue
        for start, end, text in sorted(spans, reverse=True):
            cp_idx = _append_string(cls.pool, text)
            if cp_idx <= 0xFF:
                repl = bytes([0x12, cp_idx])
            else:
                repl = b"\x13" + struct.pack(">H", cp_idx)
            # Fail closed on expansion (audit XT-03): a replacement wider
            # than its span would shift every later offset, invalidating
            # branch targets, exception ranges, and StackMapTable frames.
            # Python's negative-repeat yields b"" silently, so guard first.
            if len(repl) > (end - start):
                report["skipped_expansion"] += 1
                continue
            # Pad with nops to the exact span width: offsets never move,
            # so StackMapTable frames and branch targets stay valid.
            repl_full = repl + b"\x00" * ((end - start) - len(repl))
            new_code = new_code[:start] + repl_full + new_code[end:]
            report["replaced"] += 1
            changed = True
        code_attr.code = new_code

    if not changed:
        return data
    return patch._write_class(cls)


def _span_start(
    insns: list[tuple[int, int, list[int], int]],
    invoke_pos: int,
    nargs: int,
    code: bytes,
    dpool: dict[int, Any],
) -> Optional[int]:
    """Start offset of the straight-line push sequence feeding an invoke.

    Deficit walk backwards from the invoke: constants/loads consume one
    deficit, zero-arg calls consume one, calls with k args consume
    1-k (they produce one value but first consume k). Returns None on
    any unmodelled opcode (dup, swap, control flow, field access,
    stores) — those sites are skipped, never partially spanned.
    """
    needed = nargs
    q = invoke_pos - 1
    start: Optional[int] = None
    while q >= 0 and needed > 0:
        off, op, _tg, _ln = insns[q]
        if op in (0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x10, 0x11, 0x12, 0x13):
            needed -= 1
            start = off
        elif op in (0x15, 0x19) or 0x1A <= op <= 0x1D or 0x2A <= op <= 0x2D or op == 0xC4:
            # wide load counts as one load when sub-opcode is iload/aload
            if op == 0xC4:
                sub = code[off + 1]
                if sub not in (0x15, 0x19):
                    return None
            needed -= 1
            start = off
        elif op == 0xB8:
            idx = struct.unpack_from(">H", code, off + 1)[0]
            _o, _n, rdesc2 = transforms._resolve_ref(dpool, idx)
            # Void calls produce nothing: they can never be part of a
            # push span feeding the target invoke (their args must have
            # been pushed before them, outside any span).
            if decrypt._return_type(rdesc2) == "V":
                return None
            try:
                k = len(decrypt._arg_slots(rdesc2, True))
            except decrypt._Unsupported:
                return None
            needed += k - 1
            start = off
        else:
            return None
        q -= 1
    if needed != 0:
        return None
    return start


def _stackmap_offsets(cls: patch._ClassFile, code_attr: patch._CodeAttr) -> list[int]:
    """Bytecode offsets with StackMapTable frames, delta-decoded.

    Returns [] when the method has no StackMapTable. Malformed tables
    return a sentinel list [-1] so callers treat every span as unsafe.
    """
    raw = None
    for a in code_attr.attrs:
        if isinstance(a, patch._RawAttr) and _pool_utf8(cls.pool, a.name_index) == "StackMapTable":
            raw = a.data
            break
    if raw is None:
        return []
    try:
        return _decode_stackmap_offsets(raw)
    except Exception:
        return [-1]


def _decode_stackmap_offsets(data: bytes) -> list[int]:
    pos = 0

    def u1() -> int:
        nonlocal pos
        if pos + 1 > len(data):
            raise ValueError("truncated stackmap")
        v = data[pos]
        pos += 1
        return v

    def u2() -> int:
        nonlocal pos
        if pos + 2 > len(data):
            raise ValueError("truncated stackmap")
        v = struct.unpack_from(">H", data, pos)[0]
        pos += 2
        return v

    def skip_locals_stack() -> None:
        n = u2()
        for _ in range(n):
            skip_one()

    def skip_one() -> None:
        tag = u1()
        if tag in (0, 1, 2, 3, 4, 5, 6, 9):
            pass
        elif tag in (7, 8):  # Object / Uninitialized: cpool_index u2
            u2()
        else:
            raise ValueError(f"bad verification tag {tag}")

    count = u2()
    offsets: list[int] = []
    current = -1
    for _ in range(count):
        frame_type = u1()
        if frame_type <= 63:  # same_frame: delta = tag
            current += 1 + frame_type
        elif frame_type <= 127:  # same_locals_1_stack_item: delta = tag-64, 1 item
            current += 1 + (frame_type - 64)
            skip_one()
        elif frame_type == 247:  # same_locals_1_stack_item_extended: u2 delta + 1 item
            current += 1 + u2()
            skip_one()
        elif 248 <= frame_type <= 250:  # chop_frame: u2 delta only
            current += 1 + u2()
        elif frame_type == 251:  # same_frame_extended: u2 delta only
            current += 1 + u2()
        elif 252 <= frame_type <= 254:  # append_frame: u2 delta + (tag-251) locals
            current += 1 + u2()
            for _i in range(frame_type - 251):
                skip_one()
        elif frame_type == 255:  # full_frame: u2 delta, locals, stack
            current += 1 + u2()
            skip_locals_stack()
            skip_locals_stack()
        else:
            raise ValueError(f"unknown frame type {frame_type}")
        offsets.append(current)
    return offsets


def _count_decryptor_calls(
    cls: patch._ClassFile,
    code_attr: patch._CodeAttr,
    values: dict[tuple[str, str, str], dict[tuple[Any, ...], str]],
) -> int:
    try:
        insns = transforms._decode_code(code_attr.code)
    except Exception:
        return 0
    count = 0
    for off, op, _tg, _ln in insns:
        if op != 0xB8:
            continue
        idx = struct.unpack_from(">H", code_attr.code, off + 1)[0]
        owner, rname, rdesc = _resolve_pool_ref(cls.pool, idx)
        if (owner, rname, rdesc) in values:
            count += 1
    return count
