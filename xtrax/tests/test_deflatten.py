"""Deflatten checks: dispatcher-chain linearization + CFG cycle reconstruction."""

from __future__ import annotations

import struct
import subprocess
import zipfile
from pathlib import Path

import pytest

from xtraxlib import deflatten, patch

JDK = Path(r"C:\Program Files\Eclipse Adoptium\jdk-21.0.13.10002-hotspot\bin")
pytestmark = pytest.mark.skipif(not (JDK / "javac.exe").is_file(), reason="JDK 21 not present")


def _loop_chain_jar(tmp_path: Path) -> tuple[bytes, str]:
    """Dispatcher-flattened bounded loop, prints 3 (0+1+2).

    States: 0=BODY, 1=CHK(backedge), 2=PRINT. BODY sums, increments, then
    ends with the conditional-terminator shape real flatteners emit:
    ``if_icmplt -> CHK; const(2); istore state; goto DISP`` â€” exit edge is
    the fallthrough state store, loop edge is the branch. CHK unconditionally
    stores state=0 (the cycle). v2 reconstructs both edges; running the
    deflattened class must still print 3.
    """
    src = tmp_path / "LoopChain.java"
    src.write_text(
        "public class LoopChain {\n"
        "    public static void main(String[] args) {\n"
        "        System.out.println(3);\n"
        "    }\n"
        "}\n"
    )
    classes = tmp_path / "loop-classes"
    classes.mkdir()
    subprocess.run(
        [str(JDK / "javac.exe"), "-d", str(classes), str(src)], check=True, capture_output=True
    )
    orig_cls = (classes / "LoopChain.class").read_bytes()
    cls = patch._parse_class(orig_cls)

    def utf8(idx: int) -> str:
        e = cls.pool[idx]
        return patch._decode_mutf8(e[1]) if e and e[0] == patch.CP_UTF8 else ""

    main_attr = None
    for m in cls.methods:
        if utf8(m.name_index) == "main":
            for a in m.attrs:
                if isinstance(a, patch._CodeAttr):
                    main_attr = a
    assert main_attr is not None
    # javac emits: getstatic #F (3B), iconst_3 (1B), invokevirtual #M (3B).
    getstatic_idx = struct.unpack_from(">H", main_attr.code, 1)[0]
    invoke_idx = struct.unpack_from(">H", main_attr.code, 5)[0]
    assert main_attr.code[0] == 0xB2, main_attr.code.hex()
    assert main_attr.code[3] == 0x06, main_attr.code.hex()
    assert main_attr.code[4] == 0xB6, main_attr.code.hex()

    buf = bytearray()
    labels: dict[str, int] = {}
    fix_goto: list[tuple[int, int, str]] = []

    def here() -> int:
        return len(buf)

    def label(n: str) -> None:
        labels[n] = here()

    def b(*bs: int) -> None:
        buf.extend(bytes(bs))

    def goto(t: str) -> None:
        start = here()
        b(0xA7)
        pos = here()
        buf.extend(b"\x00\x00")
        fix_goto.append((pos, start, t))

    SUM, STATE, IVAR = 1, 2, 3
    b(0x03, 0x36, STATE)  # state=0
    b(0x03, 0x36, SUM)  # sum=0
    b(0x03, 0x36, IVAR)  # i=0
    goto("DISP")
    label("DISP")
    b(0x15, STATE)
    sw_op = here()
    b(0xAA)
    while len(buf) % 4 != 0:
        buf.append(0)
    sw_data = here()
    buf.extend(struct.pack(">iii", 0, 0, 2))  # default, low=0, high=2 (3 cases)
    case_fix = []
    for i in range(3):
        case_fix.append((here(), f"C{i}"))
        buf.extend(b"\x00\x00\x00\x00")
    # C0 (state 0, BODY): sum+=i; i++; if i<3 goto BODY(state loop) else
    # fallthrough tail state=2 (PRINT). Conditional terminator shape.
    label("C0")
    b(0x15, SUM, 0x15, IVAR, 0x60, 0x36, SUM)
    b(0x15, IVAR, 0x04, 0x60, 0x36, IVAR)
    b(0x15, IVAR, 0x06)  # iload i, iconst_3
    iflt_pos = here()
    b(0xA1, 0x00, 0x00)  # if_icmplt -> CHK_LOOP (C1, patched below)
    b(0x05, 0x36, STATE)  # state=2 (PRINT) fallthrough edge
    goto("DISP")
    # C1 (state 1, CHK_LOOP): state=0; goto DISP (unconditional backedge)
    label("C1")
    b(0x03, 0x36, STATE)
    goto("DISP")
    # C2 (state 2, PRINT): println(sum); return
    label("C2")
    b(0xB2, (getstatic_idx >> 8) & 0xFF, getstatic_idx & 0xFF)
    b(0x15, SUM)
    b(0xB6, (invoke_idx >> 8) & 0xFF, invoke_idx & 0xFF)
    b(0xB1)
    for pos, start, t in fix_goto:
        struct.pack_into(">h", buf, pos, labels[t] - start)
    struct.pack_into(">i", buf, sw_data, labels["C0"] - sw_op)
    for pos, t in case_fix:
        struct.pack_into(">i", buf, pos, labels[t] - sw_op)
    struct.pack_into(">h", buf, iflt_pos + 1, labels["C1"] - iflt_pos)
    flat_code = bytes(buf)

    cls2 = patch._parse_class(orig_cls)
    cls2.major = 49
    for m in cls2.methods:
        if utf8(m.name_index) == "main":
            for at in m.attrs:
                if isinstance(at, patch._CodeAttr):
                    at.code = flat_code
                    at.max_locals = 4
                    at.attrs = []
                    at.exception_table = []
    return patch._write_class(cls2), "3"


def _chain_jar(tmp_path: Path) -> tuple[bytes, bytes]:
    """Build (orig_class_bytes, flat_class_bytes) for println 42,7 chain."""
    src = tmp_path / "Chain.java"
    src.write_text(
        "public class Chain {\n"
        "    public static void main(String[] args) {\n"
        "        System.out.println(42);\n"
        "        System.out.println(7);\n"
        "    }\n"
        "}\n"
    )
    classes = tmp_path / "classes"
    classes.mkdir()
    subprocess.run(
        [str(JDK / "javac.exe"), "-d", str(classes), str(src)], check=True, capture_output=True
    )
    orig_cls = (classes / "Chain.class").read_bytes()
    cls = patch._parse_class(orig_cls)

    def utf8(idx: int) -> str:
        e = cls.pool[idx]
        return patch._decode_mutf8(e[1]) if e and e[0] == patch.CP_UTF8 else ""

    buf = bytearray()
    labels: dict[str, int] = {}
    fix_goto: list[tuple[int, int, str]] = []

    def here() -> int:
        return len(buf)

    def label(n: str) -> None:
        labels[n] = here()

    def b(*bs: int) -> None:
        buf.extend(bytes(bs))

    def goto(t: str) -> None:
        start = here()
        b(0xA7)
        pos = here()
        buf.extend(b"\x00\x00")
        fix_goto.append((pos, start, t))

    STATE = 2
    b(0x03)
    b(0x36, STATE)
    goto("DISP")
    label("DISP")
    b(0x15, STATE)
    sw_op = here()
    b(0xAA)
    while len(buf) % 4 != 0:
        buf.append(0)
    sw_data = here()
    buf.extend(struct.pack(">iii", 0, 0, 2))
    case_fix = []
    for i in range(3):
        case_fix.append((here(), f"C{i}"))
        buf.extend(b"\x00\x00\x00\x00")
    label("C0")
    b(0xB2, 0x00, 0x07, 0x10, 42, 0xB6, 0x00, 0x0D)
    b(0x04, 0x36, STATE)
    goto("DISP")
    label("C1")
    b(0xB2, 0x00, 0x07, 0x10, 7, 0xB6, 0x00, 0x0D)
    b(0x05, 0x36, STATE)
    goto("DISP")
    label("C2")
    b(0xB1)
    for pos, start, t in fix_goto:
        struct.pack_into(">h", buf, pos, labels[t] - start)
    struct.pack_into(">i", buf, sw_data, labels["C0"] - sw_op)
    for pos, t in case_fix:
        struct.pack_into(">i", buf, pos, labels[t] - sw_op)
    flat_code = bytes(buf)

    cls2 = patch._parse_class(orig_cls)
    cls2.major = 49
    for m in cls2.methods:
        if utf8(m.name_index) == "main":
            for at in m.attrs:
                if isinstance(at, patch._CodeAttr):
                    at.code = flat_code
                    at.max_locals = 3
                    at.attrs = []
                    at.exception_table = []
    flat_cls = patch._write_class(cls2)
    return orig_cls, flat_cls


def _run_main(tmp_path: Path, cls_bytes: bytes, main_class: str = "Chain") -> tuple[int, str]:
    d = tmp_path / "run"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{main_class}.class").write_bytes(cls_bytes)
    jar_path = tmp_path / "run.jar"
    with zipfile.ZipFile(jar_path, "w") as zf:
        zf.write(d / f"{main_class}.class", f"{main_class}.class")
    r = subprocess.run(
        [str(JDK / "java.exe"), "-cp", str(jar_path), main_class],
        capture_output=True,
        text=True,
        timeout=60,
    )
    return r.returncode, r.stdout.strip().replace("\n", ",")


def test_deflatten_chain_preserves_semantics(tmp_path: Path) -> None:
    _orig, flat_cls = _chain_jar(tmp_path)
    cls = patch._parse_class(flat_cls)

    def utf8(idx: int) -> str:
        e = cls.pool[idx]
        return patch._decode_mutf8(e[1]) if e and e[0] == patch.CP_UTF8 else ""

    flat_code = None
    for m in cls.methods:
        if utf8(m.name_index) == "main":
            for a in m.attrs:
                if isinstance(a, patch._CodeAttr):
                    flat_code = a.code
    assert flat_code is not None
    assert _run_main(tmp_path / "a", flat_cls) == (0, "42,7")

    new_code, _handlers, info = deflatten.deflatten_method(
        flat_code, [], False, pool=deflatten._pool_as_dict(cls.pool)
    )
    assert info["reason"] is None, info
    assert new_code is not None and len(new_code) < len(flat_code)

    cls3 = patch._parse_class(flat_cls)
    for m in cls3.methods:
        if utf8(m.name_index) == "main":
            for a in m.attrs:
                if isinstance(a, patch._CodeAttr):
                    a.code = new_code
    out_cls = patch._write_class(cls3)
    assert _run_main(tmp_path / "b", out_cls) == (0, "42,7")


def test_deflatten_cli_roundtrip(tmp_path: Path) -> None:
    import json
    import sys as _sys

    _orig, flat_cls = _chain_jar(tmp_path)
    flat_jar = tmp_path / "flat.jar"
    with zipfile.ZipFile(flat_jar, "w") as zf:
        zf.writestr("Chain.class", flat_cls)
    out_jar = tmp_path / "deflat.jar"
    entry = Path(__file__).resolve().parent.parent / "xtrax.py"
    proc = subprocess.run(
        [
            _sys.executable,
            "-X",
            "utf8",
            str(entry),
            "deflatten",
            str(flat_jar),
            "--out-jar",
            str(out_jar),
            "--no-cache",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    payload = json.loads(proc.stdout)
    assert payload["stage"] == "deflatten"
    assert payload["rewritten"] >= 1, payload
    assert out_jar.is_file()
    with zipfile.ZipFile(out_jar) as zf:
        out_cls = zf.read("Chain.class")
    assert _run_main(tmp_path / "cli", out_cls) == (0, "42,7")


def test_deflatten_refuses_stackmap(tmp_path: Path) -> None:
    _orig, _flat_cls = _chain_jar(tmp_path)
    new_code, _h, info = deflatten.deflatten_method(b"\x03\x36\x02\xb1", [], True, pool={})
    assert new_code is None
    assert info["reason"] == "stackmap_present"


def _main_code(tmp_path: Path) -> tuple[bytes, dict]:
    """(flat_code, pool_dict) for the chain fixture's main method."""
    _orig, flat_cls = _chain_jar(tmp_path)
    cls = patch._parse_class(flat_cls)

    def utf8(idx: int) -> str:
        e = cls.pool[idx]
        return patch._decode_mutf8(e[1]) if e and e[0] == patch.CP_UTF8 else ""

    for m in cls.methods:
        if utf8(m.name_index) == "main":
            for a in m.attrs:
                if isinstance(a, patch._CodeAttr):
                    return a.code, deflatten._pool_as_dict(cls.pool)
    raise AssertionError("main not found")


def test_deflatten_refuses_misaligned_handler(tmp_path: Path) -> None:
    # XT-17: a handler range that does not start/end on a block boundary
    # must refuse the whole method, never emit shifted offsets.
    flat_code, pool = _main_code(tmp_path)
    new_code, _h, info = deflatten.deflatten_method(flat_code, [(1, 3, 0, 0)], False, pool=pool)
    assert new_code is None
    assert info["reason"] == "handler_misaligned", info


def test_deflatten_reconstructs_cyclic_loop(tmp_path: Path) -> None:
    # v2 (insane wave): a dispatcher cycle is reconstructed as a real CFG
    # backedge, not refused. Fixture: sum loop 0..2 printed via println â€”
    # flat (dispatcher) and deflattened outputs must both print 3.
    flat_cls, expected = _loop_chain_jar(tmp_path)
    assert _run_main(tmp_path / "flat", flat_cls, "LoopChain") == (0, expected)
    cls = patch._parse_class(flat_cls)

    def utf8(idx: int) -> str:
        e = cls.pool[idx]
        return patch._decode_mutf8(e[1]) if e and e[0] == patch.CP_UTF8 else ""

    flat_code = None
    for m in cls.methods:
        if utf8(m.name_index) == "main":
            for a in m.attrs:
                if isinstance(a, patch._CodeAttr):
                    flat_code = a.code
    assert flat_code is not None
    new_code, _handlers, info = deflatten.deflatten_method(
        flat_code, [], False, pool=deflatten._pool_as_dict(cls.pool)
    )
    assert info["reason"] is None, info
    assert info.get("cyclic") is True, info
    assert new_code is not None and len(new_code) < len(flat_code)

    cls3 = patch._parse_class(flat_cls)
    for m in cls3.methods:
        if utf8(m.name_index) == "main":
            for a in m.attrs:
                if isinstance(a, patch._CodeAttr):
                    a.code = new_code
    out_cls = patch._write_class(cls3)
    assert _run_main(tmp_path / "deflat", out_cls, "LoopChain") == (0, expected)


def test_deflatten_refuses_no_dispatcher(tmp_path: Path) -> None:
    # XT-17: ordinary straight-line code is not a candidate at all.
    new_code, _h, info = deflatten.deflatten_method(b"\x04\xac", [], False, pool={})
    assert new_code is None
    assert info["reason"] == "no_dispatcher", info
