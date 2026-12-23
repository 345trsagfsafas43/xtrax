"""Audit repros for ``xtraxlib.rewrite`` (post-implementation hardening).

Prior read-only audit findings, encoded as executable repros against
synthetic javac fixtures (skipped when javac is unavailable):

1. provider+helper two-arg decryptor: ``D(prov(), mix(7))`` must be
   replaced by a single ``ldc`` with no leaked operands (balanced stack);
1b. a *void* helper call between the argument pushes must reject the
   site instead of leaking the provider operand under the ``ldc``;
2. ``dup``/``pop`` between the push and the call must skip the site;
3. a branch landing inside (or on) the invoke span must skip the site;
4. equal-length, same-key ciphertexts must pair with the correct
   plaintexts (digest pairing) or be dropped together — never swapped;
5. StackMapTable delta decoding for chop/append/same_locals frames;
6. interface-methodref decryptor resolution.

Bytecode shapes javac will not emit (dup/pop, mid-span branches, a void
call between pushes) are patched into a compiled seed method with
``patch._parse_class``/``patch._write_class``; one straight-line call
site is always left in place so ``decrypt.evaluate`` seeds the value.
"""

from __future__ import annotations

import shutil
import struct
import subprocess
import zipfile
from pathlib import Path

import pytest

from xtraxlib import decrypt, patch, rewrite, transforms

JAVAC = shutil.which("javac")
JAVAP = shutil.which("javap")
pytestmark = pytest.mark.skipif(JAVAC is None, reason="javac not available")

_DECRYPTOR_BI = """
public static String D(byte[] a, int k) {
    char[] o = new char[a.length];
    for (int i = 0; i < a.length; i++) {
        o[i] = (char) (a[i] ^ k);
    }
    return new String(o);
}
"""

_DECRYPTOR_I = """
public static String D1(int k) {
    byte[] a = __D1_CIPHER__;
    char[] o = new char[a.length];
    for (int i = 0; i < a.length; i++) {
        o[i] = (char) (a[i] ^ k);
    }
    return new String(o);
}
""".replace("__D1_CIPHER__", "new byte[]{(byte)79, (byte)78, (byte)38, (byte)38}")


def _cipher_literal(text: str, key: int) -> str:
    vals = []
    for ch in text:
        v = ord(ch) ^ key
        if v > 127:
            v -= 256
        vals.append(f"(byte){v}")
    return "new byte[]{" + ", ".join(vals) + "}"


def _compile(tmp_path: Path, source: str, jar_name: str = "in.jar") -> Path:
    src = tmp_path / "src"
    src.mkdir(parents=True, exist_ok=True)
    (src / "Dec.java").write_text(source, encoding="utf-8")
    classes = tmp_path / "classes"
    proc = subprocess.run(
        [JAVAC, "-d", str(classes), str(src / "Dec.java")],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    jar = tmp_path / jar_name
    with zipfile.ZipFile(jar, "w") as zf:
        for cls_file in sorted(classes.glob("*.class")):
            zf.write(cls_file, cls_file.name)
    return jar


def _entries(jar: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(jar) as zf:
        return {name: zf.read(name) for name in zf.namelist()}


def _jar_from_entries(tmp_path: Path, entries: dict[str, bytes], name: str) -> Path:
    jar = tmp_path / name
    with zipfile.ZipFile(jar, "w") as zf:
        for entry_name, data in entries.items():
            zf.writestr(entry_name, data)
    return jar


def _find_method(cls: patch._ClassFile, name: str) -> patch._Member:
    for member in cls.methods:
        if patch._decode_mutf8(cls.pool[member.name_index][1]) == name:
            return member
    raise KeyError(name)


def _code_attr(member: patch._Member) -> patch._CodeAttr:
    return next(a for a in member.attrs if isinstance(a, patch._CodeAttr))


def _method(cls: patch._ClassFile, name: str) -> tuple[patch._ClassFile, bytes]:
    return cls, _code_attr(_find_method(cls, name)).code


def _out_method(jar: Path, method_name: str) -> tuple[patch._ClassFile, bytes]:
    cls = patch._parse_class(_entries(jar)["Dec.class"])
    return _method(cls, method_name)


def _patch_seed(
    tmp_path: Path,
    jar: Path,
    method_name: str,
    new_code: bytes,
    max_stack: int,
    out_name: str,
) -> Path:
    """Replace one seed method's code in Dec.class; return the new jar."""
    entries = _entries(jar)
    cls = patch._parse_class(entries["Dec.class"])
    attr = _code_attr(_find_method(cls, method_name))
    attr.code = new_code
    attr.max_stack = max_stack
    entries["Dec.class"] = patch._write_class(cls)
    return _jar_from_entries(tmp_path, entries, out_name)


def _call_ref_index(code: bytes, insns: list[tuple[int, int, list[int], int]], pos: int) -> int:
    off, op, _targets, _ln = insns[pos]
    assert op == 0xB8
    return struct.unpack_from(">H", code, off + 1)[0]


def _ldc_strings(cls: patch._ClassFile, code: bytes) -> list[str]:
    out: list[str] = []
    for off, op, _targets, _ln in transforms._decode_code(code):
        if op == 0x12:
            idx = code[off + 1]
        elif op == 0x13:
            idx = struct.unpack_from(">H", code, off + 1)[0]
        else:
            continue
        entry = cls.pool[idx]
        assert entry is not None and entry[0] == patch.CP_STRING
        utf = cls.pool[entry[1]]
        assert utf is not None and utf[0] == patch.CP_UTF8
        out.append(patch._decode_mutf8(utf[1]))
    return out


def _assert_balanced_stack(cls: patch._ClassFile, code: bytes) -> None:
    """Simulate stack depth: never negative, ``areturn`` sees exactly 1."""
    depth = 0
    for off, op, _targets, _ln in transforms._decode_code(code):
        if op == 0x00 or op == 0xA7:
            pass
        elif op in (0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x10, 0x11, 0x12, 0x13):
            depth += 1
        elif op == 0x59:  # dup
            depth += 1
        elif op == 0x57:  # pop
            depth -= 1
        elif op == 0xB8:
            idx = struct.unpack_from(">H", code, off + 1)[0]
            _owner, _name, desc = rewrite._resolve_pool_ref(cls.pool, idx)
            depth -= len(decrypt._arg_slots(desc, True))
            if decrypt._return_type(desc) != "V":
                depth += 1
        elif op == 0xB0:  # areturn
            assert depth == 1, f"areturn at depth {depth} (leaked operands?)"
            depth -= 1
        else:
            raise AssertionError(f"stack sim: unmodelled opcode {op:#x} at {off}")
        assert depth >= 0, f"negative stack depth at offset {off}"
    assert depth == 0


def _javap(jar: Path, class_name: str = "Dec") -> str:
    if JAVAP is None:
        pytest.skip("javap not available")
    proc = subprocess.run(
        [JAVAP, "-c", "-p", "-classpath", str(jar), class_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return proc.stdout


def _rewrite(tmp_path: Path, jar: Path) -> tuple[dict, Path]:
    report = decrypt.evaluate(jar)
    values = rewrite.values_from_report(jar, report)
    out = tmp_path / "out.jar"
    result = rewrite.rewrite_jar(jar, values, out)
    return result, out


def test_provider_and_helper_two_arg_decryptor(tmp_path: Path) -> None:
    source = (
        "public class Dec {\n"
        + _DECRYPTOR_BI
        + """
public static int mix(int x) { return x + 7; }
public static byte[] prov() { return __CIPHER__; }
public static String m1() { return D(prov(), mix(7)); }
}
"""
    ).replace("__CIPHER__", _cipher_literal("SECRET-ONE", 14))
    jar = _compile(tmp_path, source)
    result, out = _rewrite(tmp_path, jar)
    assert result["replaced"] == 1
    cls, code = _out_method(out, "m1")
    insns = transforms._decode_code(code)
    assert insns[0][1] == 0x12  # ldc
    assert all(op != 0xB8 for _off, op, _t, _l in insns)  # no leaked calls
    assert _ldc_strings(cls, code) == ["SECRET-ONE"]
    _assert_balanced_stack(cls, code)
    assert "SECRET-ONE" in _javap(out)


def test_void_helper_between_pushes_rejected(tmp_path: Path) -> None:
    # Audit extension of repro 1: a void helper call sitting between the
    # provider push and the key push must not let the deficit walk stop
    # early and leak the provider operand under the ldc.
    source = (
        "public class Dec {\n"
        + _DECRYPTOR_BI
        + """
public static void sink(int x) { }
public static byte[] provA() { return __CIPHER__; }
public static String mStraight() { return D(provA(), 7); }
public static String mSeed() { sink(1); return D(provA(), 7); }
}
"""
    ).replace("__CIPHER__", _cipher_literal("AAAAAAAAAA", 7))
    jar = _compile(tmp_path, source)
    # Patch mSeed to: provA(); bipush 99; sink(99); bipush 7; D(...); areturn
    entries = _entries(jar)
    cls = patch._parse_class(entries["Dec.class"])
    _cls, seed_code = _method(cls, "mSeed")
    insns = transforms._decode_code(seed_code)
    names = [
        rewrite._resolve_pool_ref(cls.pool, _call_ref_index(seed_code, insns, pos))[1]
        for pos, (_o, op, _t, _l) in enumerate(insns)
        if op == 0xB8
    ]
    assert names == ["sink", "provA", "D"]
    call_positions = [p for p, (_o, op, _t, _l) in enumerate(insns) if op == 0xB8]
    sink_idx = _call_ref_index(seed_code, insns, call_positions[0])
    prov_idx = _call_ref_index(seed_code, insns, call_positions[1])
    d_idx = _call_ref_index(seed_code, insns, call_positions[2])
    new_code = (
        b"\xb8"
        + struct.pack(">H", prov_idx)
        + bytes([0x10, 99])
        + b"\xb8"
        + struct.pack(">H", sink_idx)
        + bytes([0x10, 7])
        + b"\xb8"
        + struct.pack(">H", d_idx)
        + bytes([0xB0])
    )
    jar = _patch_seed(tmp_path, jar, "mSeed", new_code, 3, "patched.jar")
    result, out = _rewrite(tmp_path, jar)
    assert result["replaced"] == 1  # only mStraight
    assert result["skipped_nonconstant"] >= 1
    cls, code = _out_method(out, "mSeed")
    assert code == new_code  # untouched, never partially spanned
    assert _ldc_strings(cls, code) == []
    _assert_balanced_stack(cls, code)
    _javap(out)


def test_dup_pop_single_arg_skipped(tmp_path: Path) -> None:
    source = (
        "public class Dec {\n"
        + _DECRYPTOR_I
        + """
public static String mStraight() { return D1(7); }
public static String mDup() { return D1(7); }
}
"""
    )
    jar = _compile(tmp_path, source)
    cls = patch._parse_class(_entries(jar)["Dec.class"])
    _cls, seed_code = _method(cls, "mDup")
    insns = transforms._decode_code(seed_code)
    d_idx = _call_ref_index(seed_code, insns, 1)
    # bipush 7; dup; pop; invokestatic D1; areturn
    new_code = bytes([0x10, 7, 0x59, 0x57, 0xB8]) + struct.pack(">H", d_idx) + bytes([0xB0])
    jar = _patch_seed(tmp_path, jar, "mDup", new_code, 2, "patched.jar")
    result, out = _rewrite(tmp_path, jar)
    assert result["replaced"] == 1  # only mStraight
    assert result["skipped_nonconstant"] >= 1
    cls, code = _out_method(out, "mDup")
    assert code == new_code  # no partial span, dup/pop preserved
    insns_out = transforms._decode_code(code)
    assert any(op == 0xB8 for _o, op, _t, _l in insns_out)
    assert _ldc_strings(cls, code) == []
    _javap(out)


def test_branch_into_span_skipped(tmp_path: Path) -> None:
    source = (
        "public class Dec {\n"
        + _DECRYPTOR_I
        + """
public static String mStraight() { return D1(7); }
public static String mGoto() { return D1(7); }
public static String mInterior() { return D1(7); }
}
"""
    )
    jar = _compile(tmp_path, source)
    entries = _entries(jar)
    cls = patch._parse_class(entries["Dec.class"])
    # mGoto: iconst_1; ifeq 6; bipush 7; bipush 9; goto 11(invoke); D1; areturn
    _c, goto_seed = _method(cls, "mGoto")
    goto_idx = _call_ref_index(goto_seed, transforms._decode_code(goto_seed), 1)
    goto_code = (
        bytes([0x04, 0x99, 0x00, 0x05, 0x10, 7, 0x10, 9, 0xA7, 0x00, 0x03, 0xB8])
        + struct.pack(">H", goto_idx)
        + bytes([0xB0])
    )
    jar = _patch_seed(tmp_path, jar, "mGoto", goto_code, 2, "goto.jar")
    # mInterior: iconst_1; ifeq 6(invoke, interior to the span); bipush 7; D1; areturn
    entries = _entries(jar)
    cls = patch._parse_class(entries["Dec.class"])
    _c, int_seed = _method(cls, "mInterior")
    int_idx = _call_ref_index(int_seed, transforms._decode_code(int_seed), 1)
    int_code = (
        bytes([0x04, 0x99, 0x00, 0x05, 0x10, 7, 0xB8]) + struct.pack(">H", int_idx) + bytes([0xB0])
    )
    jar = _patch_seed(tmp_path, jar, "mInterior", int_code, 2, "patched.jar")
    result, out = _rewrite(tmp_path, jar)
    assert result["replaced"] == 1  # only mStraight
    skipped = result["skipped_nonconstant"] + result["skipped_stackmap"]
    assert skipped >= 2
    for method_name, expected_code in (("mGoto", goto_code), ("mInterior", int_code)):
        cls, code = _out_method(out, method_name)
        assert code == expected_code
        assert _ldc_strings(cls, code) == []
    _javap(out)


def test_equal_length_same_key_pairing(tmp_path: Path) -> None:
    source = (
        (
            "public class Dec {\n"
            + _DECRYPTOR_BI
            + """
public static byte[] provA() { return __CA__; }
public static byte[] provB() { return __CB__; }
public static String mA() { return D(provA(), 7); }
public static String mB() { return D(provB(), 7); }
}
"""
        )
        .replace("__CA__", _cipher_literal("AAAAAAAAAA", 7))
        .replace("__CB__", _cipher_literal("BBBBBBBBBB", 7))
    )
    jar = _compile(tmp_path, source)
    report = decrypt.evaluate(jar)
    ok_values = {j["value"] for j in report["jobs"] if j.get("ok")}
    assert ok_values == {"AAAAAAAAAA", "BBBBBBBBBB"}
    values = rewrite.values_from_report(jar, report)
    out = tmp_path / "out.jar"
    result = rewrite.rewrite_jar(jar, values, out)
    cls_a, code_a = _out_method(out, "mA")
    cls_b, code_b = _out_method(out, "mB")
    a_texts = _ldc_strings(cls_a, code_a)
    b_texts = _ldc_strings(cls_b, code_b)
    # Correct digest pairing, or both dropped together. A swapped
    # pairing (wrong plaintext at a site) fails either way.
    correct = result["replaced"] == 2 and a_texts == ["AAAAAAAAAA"] and b_texts == ["BBBBBBBBBB"]
    dropped_both = result["replaced"] == 0 and a_texts == [] and b_texts == []
    assert correct or dropped_both
    assert a_texts != ["BBBBBBBBBB"] and b_texts != ["AAAAAAAAAA"]


def test_stackmap_offsets_chop_append_same_locals() -> None:
    # count=4
    # chop_frame(248) delta=10           -> -1+1+10 = 10
    # append_frame(252) delta=5, 1 local (tag 1 = integer) -> 10+1+5 = 16
    # same_locals_1_stack_item(67) delta=3, stack tag 7 + u2 -> 16+1+3 = 20
    # same_frame(5) delta=5              -> 20+1+5 = 26
    data = bytes(
        [
            0x00,
            0x04,
            248,
            0x00,
            0x0A,
            252,
            0x00,
            0x05,
            0x01,
            67,
            0x07,
            0x00,
            0x04,
            0x05,
        ]
    )
    assert rewrite._decode_stackmap_offsets(data) == [10, 16, 20, 26]
    with pytest.raises(ValueError):
        rewrite._decode_stackmap_offsets(bytes([0x00, 0x01, 248, 0x00]))  # truncated u2
    with pytest.raises(ValueError):
        # append_frame carrying an unknown verification tag (99)
        rewrite._decode_stackmap_offsets(bytes([0x00, 0x01, 252, 0x00, 0x00, 99]))


def test_resolve_interface_methodref() -> None:
    pool: list[tuple[int, object] | None] = [
        None,
        (patch.CP_UTF8, b"IFace"),
        (patch.CP_CLASS, 1),
        (patch.CP_UTF8, b"D"),
        (patch.CP_UTF8, b"([BI)Ljava/lang/String;"),
        (patch.CP_NAME_AND_TYPE, (3, 4)),
        (patch.CP_INTERFACE_METHODREF, (2, 5)),
        (patch.CP_METHODREF, (2, 5)),
    ]
    expected = ("IFace", "D", "([BI)Ljava/lang/String;")
    assert rewrite._resolve_pool_ref(pool, 6) == expected  # InterfaceMethodref
    assert rewrite._resolve_pool_ref(pool, 7) == expected  # plain Methodref
    assert rewrite._resolve_pool_ref(pool, 0) == ("", "", "")
    assert rewrite._resolve_pool_ref(pool, 999) == ("", "", "")
