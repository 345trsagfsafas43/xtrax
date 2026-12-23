"""Self-checks for the string-decryptor evaluation pass in ``xtraxlib.decrypt``.

These tests assert the report's structure and the known corpus outcomes, not
exact plaintext values: the interpreter/harness fixes are still landing, so a
job that reports ``ok`` must carry a string value, and a job that does not
must carry a documented reason.
"""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

from xtraxlib import decrypt, patch, paths

JDK21 = Path(r"C:\Program Files\Eclipse Adoptium\jdk-21.0.13.10002-hotspot\bin")


def _jar(name: str) -> Path:
    p = paths.ROOT / "corpus" / name
    if not p.is_file():
        pytest.skip(f"corpus jar missing: {p}")
    return p


def test_plain_has_no_decryptors() -> None:
    result = decrypt.evaluate(_jar("plain/sample.jar"))
    assert result["version"] == 2
    assert result["jvm_fallback"] == "disabled"
    assert result["stage"] == "decrypt"
    assert result["decryptors_found"] == 0
    assert result["evaluated"] == 0
    assert result["jobs"] == []


def test_skid_finds_decryptors() -> None:
    result = decrypt.evaluate(_jar("skidfuscator/sample-skid.jar"))
    assert result["version"] == 2
    assert result["stage"] == "decrypt"
    assert result["decryptors_found"] >= 1
    jobs = result["jobs"]
    assert jobs
    required = {"class", "method", "descriptor", "engine", "supported", "ok"}
    reasons: list[str] = []
    for job in jobs:
        assert required <= set(job)
        if job["ok"]:
            assert isinstance(job["value"], str)
        else:
            reason = job.get("reason")
            if isinstance(reason, str) and reason:
                reasons.append(reason)
    # Either something evaluated, or the failures are documented on the jobs.
    assert any(job["supported"] or job["ok"] for job in jobs) or reasons


def test_missing_jar_report(tmp_path: Path) -> None:
    result = decrypt.evaluate(tmp_path / "does-not-exist.jar")
    assert "error" in result
    assert result["evaluated"] == 0
    assert result["decryptors_found"] == 0
    assert result["jobs"] == []


def test_branchlock_no_crash() -> None:
    result = decrypt.evaluate(_jar("branchlock/sample-bl.jar"))
    assert isinstance(result, dict)
    found = result["decryptors_found"]
    assert isinstance(found, int) and not isinstance(found, bool)
    assert found >= 0


def test_cli_decrypt_plain() -> None:
    jar = _jar("plain/sample.jar")
    proc = subprocess.run(
        [
            sys.executable,
            "-X",
            "utf8",
            str(paths.XTRAX_DIR / "xtrax.py"),
            "decrypt",
            str(jar),
            "--no-cache",
        ],
        cwd=str(paths.ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    payload: dict[str, Any] = json.loads(proc.stdout)
    assert payload["stage"] == "decrypt"
    assert payload["decryptors_found"] == 0


@pytest.mark.skipif(not (JDK21 / "javac.exe").is_file(), reason="JDK 21 not present")
def test_zkm_mutablecallsite_indy_fold(tmp_path: Path) -> None:
    """Insane wave: ZKM MutableCallSite invokedynamic folds to its (IJ)
    lookup without executing anything. Fixture: javac-compiled ProbeIndy
    (lookup xor-decrypts {'x','}'}) patched in-place — pool surgery adds
    the bootstrap + indy entries, use() calls the indy with (0, 7L).
    Harvest must resolve the indy to lookup and evaluate() must return
    chr(ord('x')^7)+chr(ord('}')^7) == '\\x7fz' via interpret.
    """
    src = tmp_path / "ProbeIndy.java"
    src.write_text(
        "public class ProbeIndy {\n"
        "  public static String lookup(int idx, long key) {\n"
        "    char[] enc = { 'x', '}' };\n"
        "    char[] out = new char[enc.length];\n"
        "    for (int i = 0; i < enc.length; i++) out[i] = (char)(enc[i] ^ (int)key);\n"
        "    return new String(out);\n"
        "  }\n"
        "  public static String use() { return lookup(0, 7L); }\n"
        "}\n"
    )
    classes_dir = tmp_path / "classes"
    classes_dir.mkdir()
    subprocess.run(
        [str(JDK21 / "javac.exe"), "-d", str(classes_dir), str(src)],
        check=True,
        capture_output=True,
        timeout=120,
    )
    cls = patch._parse_class((classes_dir / "ProbeIndy.class").read_bytes())

    def utf8(idx: int) -> str:
        e = cls.pool[idx]
        return patch._decode_mutf8(e[1]) if e and e[0] == patch.CP_UTF8 else ""

    def find_utf8(text: str) -> Any:
        for i, e in enumerate(cls.pool):
            if e and e[0] == patch.CP_UTF8:
                try:
                    if patch._decode_mutf8(e[1]) == text:
                        return i
                except Exception:
                    continue
        return None

    def add_utf8(text: str) -> int:
        idx = find_utf8(text)
        if idx is not None:
            return idx
        cls.pool.append((patch.CP_UTF8, patch._encode_mutf8(text)))
        return len(cls.pool) - 1

    def add_class(name: str) -> int:
        ni = add_utf8(name)
        for i, e in enumerate(cls.pool):
            if e and e[0] == patch.CP_CLASS and e[1] == ni:
                return i
        cls.pool.append((patch.CP_CLASS, ni))
        return len(cls.pool) - 1

    def add_nat(name: str, desc: str) -> int:
        ni, di = add_utf8(name), add_utf8(desc)
        for i, e in enumerate(cls.pool):
            if e and e[0] == patch.CP_NAME_AND_TYPE and e[1] == (ni, di):
                return i
        cls.pool.append((patch.CP_NAME_AND_TYPE, (ni, di)))
        return len(cls.pool) - 1

    def add_ref(tag: int, owner: str, name: str, desc: str) -> int:
        ci, ni = add_class(owner), add_nat(name, desc)
        for i, e in enumerate(cls.pool):
            if e and e[0] == tag and e[1] == (ci, ni):
                return i
        cls.pool.append((tag, (ci, ni)))
        return len(cls.pool) - 1

    def add_mh(kind: int, refidx: int) -> int:
        for i, e in enumerate(cls.pool):
            if e and e[0] == patch.CP_METHOD_HANDLE and e[1] == (kind, refidx):
                return i
        cls.pool.append((patch.CP_METHOD_HANDLE, (kind, refidx)))
        return len(cls.pool) - 1

    lookup_ref = add_ref(patch.CP_METHODREF, "ProbeIndy", "lookup", "(IJ)Ljava/lang/String;")
    lookup_mh = add_mh(6, lookup_ref)
    settarget_ref = add_ref(
        patch.CP_METHODREF,
        "java/lang/invoke/MutableCallSite",
        "setTarget",
        "(Ljava/lang/invoke/MethodHandle;)V",
    )
    bsm_desc = (
        "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
        "Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;"
    )
    bsm_ref = add_ref(patch.CP_METHODREF, "ProbeIndy", "bootstrap", bsm_desc)
    bsm_mh = add_mh(6, bsm_ref)
    indy_nat = add_nat("a", "(IJ)Ljava/lang/String;")
    cls.pool.append((patch.CP_INVOKE_DYNAMIC, (0, indy_nat)))
    indy_idx = len(cls.pool) - 1

    mcs_class = add_class("java/lang/invoke/MutableCallSite")
    mcs_init = add_ref(
        patch.CP_METHODREF,
        "java/lang/invoke/MutableCallSite",
        "<init>",
        "(Ljava/lang/invoke/MethodType;)V",
    )
    bsm_code = bytearray()
    bsm_code += bytes([0xBB, (mcs_class >> 8) & 0xFF, mcs_class & 0xFF, 0x59, 0x2C])
    bsm_code += bytes([0xB7, (mcs_init >> 8) & 0xFF, mcs_init & 0xFF, 0x4D])
    if lookup_mh <= 0xFF:
        bsm_code += bytes([0x12, lookup_mh & 0xFF])
    else:
        bsm_code += bytes([0x13, (lookup_mh >> 8) & 0xFF, lookup_mh & 0xFF])
    bsm_code += bytes([0xB6, (settarget_ref >> 8) & 0xFF, settarget_ref & 0xFF, 0x2D, 0xB0])

    new_member = patch._Member(0x0009, add_utf8("bootstrap"), add_utf8(bsm_desc), [])
    code_name_idx = add_utf8("Code")
    code_attr = patch._CodeAttr(
        name_index=code_name_idx,
        max_stack=4,
        max_locals=4,
        code=bytes(bsm_code),
        exception_table=[],
        attrs=[],
    )
    new_member.attrs.append(code_attr)
    cls.methods.append(new_member)

    raw_long = struct.pack(">q", 7)
    long_idx = None
    for i, e in enumerate(cls.pool):
        if e and e[0] == patch.CP_LONG:
            long_idx = i
            break
    if long_idx is None:
        cls.pool.append((patch.CP_LONG, raw_long))
        cls.pool.append(None)
        long_idx = len(cls.pool) - 2

    use_code = bytearray()
    use_code += bytes([0x03])
    use_code += bytes([0x14, (long_idx >> 8) & 0xFF, long_idx & 0xFF])
    use_code += bytes([0xBA, (indy_idx >> 8) & 0xFF, indy_idx & 0xFF, 0x00, 0x00])
    use_code += bytes([0xB0])
    patched_use = False
    for m in cls.methods:
        if utf8(m.name_index) == "use" and utf8(m.desc_index) == "()Ljava/lang/String;":
            for a in m.attrs:
                if isinstance(a, patch._CodeAttr):
                    a.code = bytes(use_code)
                    a.max_stack = 3
                    a.max_locals = 1
                    a.attrs = []
                    a.exception_table = []
                    patched_use = True
    assert patched_use

    bm_body = struct.pack(">H", 1) + struct.pack(">H", bsm_mh) + struct.pack(">H", 0)
    cls.attrs.append(patch._RawAttr(add_utf8("BootstrapMethods"), bm_body))
    cls.major = 51

    jar_path = tmp_path / "probe-indy.jar"
    with zipfile.ZipFile(jar_path, "w") as zf:
        zf.writestr("ProbeIndy.class", patch._write_class(cls))

    result = decrypt.evaluate(jar_path)
    assert result["decryptors_found"] >= 1, result
    ok_jobs = [j for j in result["jobs"] if j["ok"]]
    assert ok_jobs, result["jobs"]
    values = {j["value"] for j in ok_jobs}
    assert chr(ord("x") ^ 7) + chr(ord("}") ^ 7) in values


def test_negative_newarray_rejected() -> None:
    # Minimal class in _load_class's shape: bipush -1; newarray byte; areturn.
    # A negative array size is a runtime failure, so it must surface as a clean
    # interpreter failure, not a leaked ValueError from bytearray(-1).
    method = {
        "access": 0,
        "name": "m",
        "desc": "()[B",
        "code": bytes([0x10, 0xFF, 0xBC, 0x08, 0xB0]),
        "handlers": [],
        "insns": [(0, 0x10, [], 2), (2, 0xBC, [], 2), (4, 0xB0, [], 1)],
    }
    classes: dict[str, Any] = {
        "C": {"pool": {}, "methods": {("m", "()[B"): method}},
    }
    with pytest.raises((decrypt._DecryptorFailure, decrypt._Unsupported)):
        decrypt._interpret(classes, "C", "m", "()[B", [])
