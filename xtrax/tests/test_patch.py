"""Patch rule engine tests: class round-trip, bytecode patches, string patches, JVM oracle."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

from xtraxlib import classfile, patch, paths

PLAIN_JAR = paths.ROOT / "corpus" / "plain" / "sample.jar"
ORACLE_RULES = paths.ROOT / "corpus" / "configs" / "patch-plain.json"
JAVA = shutil.which("java")
VERIFY_HEX = "2ab4004c99000504ac2ab40009b800504c2a2b2ab4000fb60054b60057b5004c2ab4004cac"


def _write_rules(path: Path, rules: list[dict[str, Any]]) -> Path:
    path.write_text(json.dumps({"schema": 1, "name": "test", "rules": rules}), encoding="utf-8")
    return path


def _run_jar(jar: Path, *args: str) -> subprocess.CompletedProcess[str]:
    assert JAVA, "java executable not found"
    return subprocess.run(
        [JAVA, "-Xverify:all", "-jar", str(jar), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )


def _zip_map(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as zf:
        return {info.filename: zf.read(info) for info in zf.infolist() if not info.is_dir()}


# ── parser / writer ───────────────────────────────────────────────────────


def test_roundtrip_is_byte_identical_for_plain_classes() -> None:
    with zipfile.ZipFile(PLAIN_JAR) as zf:
        for info in zf.infolist():
            if not info.filename.endswith(".class"):
                continue
            raw = zf.read(info)
            assert patch._write_class(patch._parse_class(raw)) == raw, info.filename


def test_extract_verify_method_code() -> None:
    with zipfile.ZipFile(PLAIN_JAR) as zf:
        cls = patch._parse_class(zf.read("sample/License.class"))
    method = next(
        m
        for m in cls.methods
        if patch._member_name(cls.pool, m.name_index) == "verify"
        and patch._member_name(cls.pool, m.desc_index) == "()Z"
    )
    code = next(a for a in method.attrs if isinstance(a, patch._CodeAttr))
    assert code.code.hex() == VERIFY_HEX
    assert (code.max_stack, code.max_locals) == (3, 2)
    assert code.exception_table == []


# ── replacement bytecode pre-flight ───────────────────────────────────────


@pytest.mark.parametrize(
    "code_hex",
    [
        "04 ac",  # iconst_1; ireturn
        "03 ac",  # iconst_0; ireturn
        "10 2a ac",  # bipush 42; ireturn
        "11 04 d2 ac",  # sipush 1234; ireturn
        "12 00 ac",  # ldc #0; ireturn
        "13 00 01 ac",  # ldc_w #1; ireturn
        "14 00 02 57 04 ac",  # ldc2_w #2; pop2; iconst_1; ireturn
        "2a b6 00 01 57 04 ac",  # aload_0; invokevirtual #1; pop; iconst_1; ireturn
        "b9 00 01 01 00 57 04 ac",  # invokeinterface #1 count 1; pop; iconst_1; ireturn
        "c4 15 00 01 ac",  # wide iload 1; ireturn
        "c4 84 00 01 00 01 03 ac",  # wide iinc 1, 1; iconst_0; ireturn
        "01 bf",  # aconst_null; athrow (straight-line throw, no frames needed)
        "b1",  # return
    ],
)
def test_preflight_accepts_straight_line_code(code_hex: str) -> None:
    patch.validate_replacement_code(bytes.fromhex(code_hex))
    # Same verdict with keep_code_attributes set: straight-line stays allowed.
    patch.validate_replacement_code(bytes.fromhex(code_hex), keep_code_attributes=True)


@pytest.mark.parametrize(
    ("code_hex", "label"),
    [
        ("03 9a 00 04 04 ac", "0x9a (ifne)"),
        ("a7 00 04 03 ac", "0xa7 (goto)"),
        ("03 03 a2 00 03 ac", "0xa2 (if_icmpge)"),
        ("01 c6 00 04 03 ac", "0xc6 (ifnull)"),
        ("01 c7 00 04 03 ac", "0xc7 (ifnonnull)"),
        ("a8 00 03 00", "0xa8 (jsr)"),
        ("a9 00", "0xa9 (ret)"),
        ("c8 00 00 00 05 03 ac", "0xc8 (goto_w)"),
        ("c9 00 00 00 05 03 ac", "0xc9 (jsr_w)"),
        (
            "aa 000000 00000014 00000000 00000000 00000014 03 ac",
            "0xaa (tableswitch)",
        ),
        (
            "ab 000000 00000014 00000001 00000000 00000014 03 ac",
            "0xab (lookupswitch)",
        ),
    ],
)
def test_preflight_rejects_branchy_code_naming_opcode(code_hex: str, label: str) -> None:
    with pytest.raises(patch.RuleError) as excinfo:
        patch.validate_replacement_code(bytes.fromhex(code_hex))
    message = str(excinfo.value)
    assert label in message
    assert "StackMapTable" in message
    assert "keep_code_attributes" in message
    assert isinstance(excinfo.value, ValueError)


@pytest.mark.parametrize(
    ("code_hex", "fragment"),
    [
        # Branch targets outside [0, len(code)).
        ("9a 00 7f 03 ac", "outside the code bounds"),
        ("a7 ff fb", "outside the code bounds"),
        ("c8 00 00 00 ff 03 ac", "outside the code bounds"),
        (
            "aa 000000 00000040 00000000 00000000 00000040 03 ac",
            "outside the code bounds",
        ),
        # Branch target landing inside another instruction's operands.
        ("a7 00 02 10 05 ac", "instruction boundary"),
        ("03 10 05 9a ff ff 04 ac", "instruction boundary"),
        # Malformed switches.
        (
            "aa 000000 00000014 00000001 00000000 00000014 03 ac",
            "low 1 > high 0",
        ),
        ("aa 000000 00000014 00000000 00000002", "truncated tableswitch"),
        ("ab 000000 00000014 ffffffff 03 ac", "negative pair count"),
        ("ab 000000 00000014 00000005 03 ac", "truncated lookupswitch"),
    ],
)
def test_preflight_rejects_bad_branch_targets(code_hex: str, fragment: str) -> None:
    # Target validation runs in both modes, with and without attribute keeping.
    for keep in (False, True):
        with pytest.raises(patch.RuleError, match=fragment):
            patch.validate_replacement_code(bytes.fromhex(code_hex), keep_code_attributes=keep)


@pytest.mark.parametrize(
    ("code_hex", "fragment"),
    [
        ("04 10", "truncated instruction"),
        ("10", "truncated instruction"),
        ("b2 00", "truncated instruction"),
        ("b9 00 01 01", "truncated instruction"),
        ("aa 00 00", "truncated 0xaa"),
        ("c4", "truncated wide"),
        ("c4 15 00", "truncated wide"),
        ("c4 84 00 01 00", "truncated wide"),
    ],
)
def test_preflight_rejects_truncated_instructions(code_hex: str, fragment: str) -> None:
    with pytest.raises(patch.RuleError, match=fragment):
        patch.validate_replacement_code(bytes.fromhex(code_hex))


@pytest.mark.parametrize(
    ("opcode_hex", "label"),
    [
        ("fe", "0xfe"),
        ("ff", "0xff"),
        ("ca", "0xca"),
        ("cb", "0xcb"),
        ("fd", "0xfd"),
    ],
)
def test_preflight_rejects_unknown_or_reserved_opcodes(opcode_hex: str, label: str) -> None:
    code = bytes.fromhex(f"04 {opcode_hex}")
    for keep in (False, True):
        with pytest.raises(patch.RuleError) as excinfo:
            patch.validate_replacement_code(code, keep_code_attributes=keep)
        message = str(excinfo.value)
        assert "unknown or reserved opcode" in message
        assert label in message
        assert "offset 1" in message


@pytest.mark.parametrize("code_hex", ["c4 00", "c4 2a", "c4 ac", "c4 b1"])
def test_preflight_rejects_invalid_wide_prefix(code_hex: str) -> None:
    with pytest.raises(patch.RuleError, match="invalid wide prefix"):
        patch.validate_replacement_code(bytes.fromhex(code_hex))


def test_preflight_rejects_empty_code() -> None:
    with pytest.raises(patch.RuleError, match="must not be empty"):
        patch.validate_replacement_code(b"")


def test_preflight_allows_branchy_with_keep_code_attributes(tmp_path: Path) -> None:
    code_hex = "03 9a 00 04 04 ac"
    assert (
        patch.validate_replacement_code(bytes.fromhex(code_hex), keep_code_attributes=True) is None
    )
    rules = _write_rules(
        tmp_path / "keep.json",
        [
            {
                "id": "keep-branchy",
                "kind": "method_body",
                "class": "sample/License",
                "method": "verify",
                "descriptor": "()Z",
                "replacement": code_hex,
                "max_stack": 1,
                "max_locals": 1,
                "keep_code_attributes": True,
            }
        ],
    )
    _normalized, _meta, load_errors = patch.load_rules(rules)
    assert load_errors == []
    out = tmp_path / "keep.jar"
    result = patch.patch_jar(PLAIN_JAR, rules, out)
    assert result["ok"] is True
    assert result["status"] == "applied"
    assert result["applied_count"] == 1
    assert result["error_count"] == 0
    assert result["applied"][0]["patched"]["code_hex"] == "039a000404ac"
    assert result["patched_jar"] == str(out)
    assert out.is_file()


def test_preflight_branchy_rule_without_keep_is_a_rule_error(tmp_path: Path) -> None:
    rules = _write_rules(
        tmp_path / "ifne.json",
        [
            {
                "id": "branchy",
                "kind": "method_body",
                "class": "sample/License",
                "method": "verify",
                "descriptor": "()Z",
                "replacement": "03 9a 00 04 04 ac",
                "max_stack": 1,
                "max_locals": 1,
            }
        ],
    )
    normalized, _meta, load_errors = patch.load_rules(rules)
    assert "error" in normalized[0]
    assert "0x9a (ifne)" in normalized[0]["error"]
    assert load_errors == [
        {"rule": "branchy", "kind": "method_body", "error": normalized[0]["error"]}
    ]
    out = tmp_path / "ifne.jar"
    result = patch.patch_jar(PLAIN_JAR, rules, out)
    assert result["ok"] is False
    assert result["status"] == "error"
    assert result["error_count"] == 1
    assert result["applied_count"] == 0
    assert result["changed_classes"] == 0
    assert result["patched_jar"] is None
    assert not out.exists()


def test_oracle_rules_pass_preflight() -> None:
    normalized, _meta, load_errors = patch.load_rules(ORACLE_RULES)
    assert load_errors == []
    rule = normalized[0]
    assert rule["replacement"] == b"\x04\xac"
    assert rule["keep_code_attributes"] is False
    patch.validate_replacement_code(rule["replacement"])


# ── modified UTF-8 ────────────────────────────────────────────────────────


def test_mutf8_encode_reference_bytes() -> None:
    assert patch._encode_mutf8("") == b""
    assert patch._encode_mutf8("\x00") == b"\xc0\x80"
    assert patch._encode_mutf8("A") == b"A"
    assert patch._encode_mutf8("\x7f") == b"\x7f"
    assert patch._encode_mutf8("\x80") == b"\xc2\x80"
    assert patch._encode_mutf8("\u07ff") == b"\xdf\xbf"
    assert patch._encode_mutf8("\u0800") == b"\xe0\xa0\x80"
    assert patch._encode_mutf8("\u2713") == b"\xe2\x9c\x93"
    assert patch._encode_mutf8("\uffff") == b"\xef\xbf\xbf"
    # Supplementary code points: two 3-byte UTF-16 surrogate halves.
    assert patch._encode_mutf8("\U00010000") == b"\xed\xa0\x80\xed\xb0\x80"
    assert patch._encode_mutf8("\U0001f600") == b"\xed\xa0\xbd\xed\xb8\x80"
    assert patch._encode_mutf8("\U0010ffff") == b"\xed\xaf\xbf\xed\xbf\xbf"


def test_mutf8_roundtrip_scalars() -> None:
    samples = [
        "",
        "\x00",
        "ok \U0001f600 end",
        "\u4f60\u597d\u4e16\u754c",  # CJK
        "caf\u00e9 \u2713",
        "mix \x00 \u00e9 \u6f22 \U0001f680 \U0010ffff",
        "\u007f\u0080\u07ff\u0800",
        "\ud7ff\ue000",  # neighbours of the surrogate block
        "\U00010000",
        "\U0010ffff",
        "a\U00010000\u4e2d\x00\U0010ffffz",
    ]
    for text in samples:
        raw = patch._encode_mutf8(text)
        assert patch._decode_mutf8(raw) == text, repr(text)

    # Every BMP scalar value in one pass.
    bmp = "".join(chr(c) for c in range(0x10000) if not 0xD800 <= c <= 0xDFFF)
    assert patch._decode_mutf8(patch._encode_mutf8(bmp)) == bmp

    # Astral plane: deterministic stride sample plus both boundaries.
    astral = [chr(c) for c in range(0x10000, 0x110000, 251)]
    astral += ["\U00010000", "\U0010ffff"]
    text = "".join(astral)
    assert patch._decode_mutf8(patch._encode_mutf8(text)) == text


@pytest.mark.parametrize(
    ("raw", "fragment"),
    [
        (b"\x00", "NUL"),
        (b"a\x00b", "NUL"),
        (b"\xc0\x81", "overlong"),
        (b"\xc1\xbf", "overlong"),
        (b"\xc2", "truncated"),
        (b"\xe0\xa0", "truncated"),
        (b"\xe2\x82", "truncated"),
        (b"\xc3\x28", "continuation"),
        (b"\xe2\x28\xa1", "continuation"),
        (b"\xe2\x82\x28", "continuation"),
        (b"\x80", "lead byte"),
        (b"\xbf", "lead byte"),
        (b"\xff", "lead byte"),
        (b"\xe0\x80\x80", "overlong"),  # overlong NUL
        (b"\xe0\x81\x81", "overlong"),  # overlong 'A'
        (b"\xed\xa0\x80", "lone high surrogate"),
        (b"\xed\xb0\x80", "lone low surrogate"),
        (b"\xed\xa0\x80A", "lone high surrogate"),
        (b"\xed\xa0\x80\xed\xa0\x80", "lone high surrogate"),
        (b"\xed\xb0\x80\xed\xa0\x80", "lone low surrogate"),
        (b"\xf0\x9f\x98\x80", "4-byte"),  # standard UTF-8 emoji, not MUTF-8
        (b"\xf4\x90\x80\x80", "4-byte"),  # would decode above U+10FFFF
        (b"\xf8\x88\x80\x80\x80", "lead byte"),
    ],
)
def test_mutf8_decode_rejects_malformed(raw: bytes, fragment: str) -> None:
    with pytest.raises(ValueError) as excinfo:
        patch._decode_mutf8(raw)
    # Exactly ValueError, not a UnicodeDecodeError or another subclass.
    assert type(excinfo.value) is ValueError
    assert fragment in str(excinfo.value)


def test_mutf8_lone_surrogate_semantics() -> None:
    # Encoding matches Java DataOutputStream.writeUTF: a lone surrogate is
    # written as its 3-byte UTF-16 code-unit form. Decoding those bytes raises
    # ValueError because a class-file Utf8 must not carry an unpaired half.
    encoded_high = patch._encode_mutf8("\ud800")
    assert encoded_high == b"\xed\xa0\x80"
    with pytest.raises(ValueError, match="lone high surrogate"):
        patch._decode_mutf8(encoded_high)

    encoded_low = patch._encode_mutf8("\udfff")
    assert encoded_low == b"\xed\xbf\xbf"
    with pytest.raises(ValueError, match="lone low surrogate"):
        patch._decode_mutf8(encoded_low)

    # A proper high+low pair is the same 6 bytes as the astral character and
    # decodes back to one code point.
    assert patch._encode_mutf8("\ud83d\ude00") == patch._encode_mutf8("\U0001f600")
    assert patch._decode_mutf8(b"\xed\xa0\xbd\xed\xb8\x80") == "\U0001f600"
    assert patch._decode_mutf8(b"\xed\xa0\x80\xed\xb0\x80") == "\U00010000"
    assert patch._decode_mutf8(b"\xed\xaf\xbf\xed\xbf\xbf") == "\U0010ffff"


def test_mutf8_bad_constant_in_entry_helpers() -> None:
    pool: list[Any] = [
        None,
        (patch.CP_UTF8, b"\xed\xa0\x80"),
        (patch.CP_UTF8, b"Code"),
    ]
    with pytest.raises(patch.ClassFormatError, match="modified UTF-8"):
        patch._decode_utf8_entry(pool, 1)
    # Attribute-name probing tolerates malformed constants instead of raising.
    assert patch._utf8_entry_opt(pool, 1) is None
    assert patch._utf8_entry_opt(pool, 2) == "Code"


def test_string_constant_patch_roundtrips_astral_text(tmp_path: Path) -> None:
    jar = _duplicated_string_jar(tmp_path)
    new_text = "ok \U0001f600 end \u6f22\u5b57 caf\u00e9"
    rules = _write_rules(
        tmp_path / "astral.json",
        [
            {
                "id": "astral",
                "kind": "string_constant",
                "from": "unlicensed copy",
                "to": new_text,
            }
        ],
    )
    out = tmp_path / "astral.jar"
    result = patch.patch_jar(jar, rules, out)
    assert result["ok"] is True
    assert result["applied_count"] == 1
    assert result["applied"][0]["patched"]["value"] == new_text

    # Read back through patch.py's own MUTF-8 decoder: an astral char is the
    # 6-byte surrogate-pair form in the CONSTANT_Utf8 entry.
    with zipfile.ZipFile(out) as zf:
        cls = patch._parse_class(zf.read("sample/License.class"))
    raw_utf8 = [entry[1] for entry in cls.pool if entry is not None and entry[0] == patch.CP_UTF8]
    assert patch._encode_mutf8(new_text) in raw_utf8
    decoded_strings = [
        patch._decode_utf8_entry(cls.pool, entry[1])
        for entry in cls.pool
        if entry is not None and entry[0] == patch.CP_STRING
    ]
    assert new_text in decoded_strings


# ── oracle: method body replacement ───────────────────────────────────────


def test_oracle_patch_replaces_verify_and_jvm_accepts_it(tmp_path: Path) -> None:
    out = tmp_path / "sample-patched.jar"
    result = patch.patch_jar(PLAIN_JAR, ORACLE_RULES, out)
    assert result["stage"] == "patch"
    assert result["patch_version"] == patch.PATCH_VERSION
    assert result["ok"] is True
    assert result["status"] == "applied"
    assert result["error_count"] == 0
    assert result["applied_count"] == 1
    assert result["missed_count"] == 0
    assert result["skipped_count"] == 0
    assert result["missed"] == []
    assert result["changed_classes"] == 1
    assert result["changed_entries"] == ["sample/License.class"]
    assert result["rules"]["name"] == "plain-license-verify-oracle"
    assert result["patched_jar"] == str(out)
    assert result["patched_sha256"] == patch.sha256_file(out)

    applied = result["applied"][0]
    assert applied["rule"] == "license-verify-true"
    assert applied["class"] == "sample/License"
    assert applied["method"] == "verify"
    assert applied["descriptor"] == "()Z"
    assert applied["original"]["code_hex"] == VERIFY_HEX
    assert applied["original"]["code_len"] == 37
    assert (applied["original"]["max_stack"], applied["original"]["max_locals"]) == (
        3,
        2,
    )
    assert applied["patched"] == {
        "code_hex": "04ac",
        "code_len": 2,
        "max_stack": 1,
        "max_locals": 1,
    }

    # Only the targeted class entry differs; manifest and all other entries survive.
    before, after = _zip_map(PLAIN_JAR), _zip_map(out)
    assert set(before) == set(after)
    for name in before:
        if name == "sample/License.class":
            assert before[name] != after[name]
        else:
            assert before[name] == after[name], name

    if not JAVA:
        pytest.skip("java executable not found")
    original_run = _run_jar(PLAIN_JAR, "guest", "bad")
    assert original_run.returncode == 0
    assert "status=unlicensed" in original_run.stdout

    patched_run = _run_jar(out, "guest", "bad")
    assert patched_run.returncode == 0, patched_run.stderr
    assert "status=ok" in patched_run.stdout
    assert "status=unlicensed" not in patched_run.stdout
    assert "tier=pro level=2" in patched_run.stdout
    assert "features=core,profiles,macro-editor" in patched_run.stdout

    # The patch engine reports valid bytecode to the class parser as well.
    with zipfile.ZipFile(out) as zf:
        parsed = classfile.parse_class(zf.read("sample/License.class"))
    assert parsed.name == "sample/License"
    assert "verified" in [f[0] for f in parsed.fields]


def test_recorded_original_can_undo_the_patch(tmp_path: Path) -> None:
    patched = tmp_path / "patched.jar"
    result = patch.patch_jar(PLAIN_JAR, ORACLE_RULES, patched)
    original = result["applied"][0]["original"]
    undo_rules = _write_rules(
        tmp_path / "undo.json",
        [
            {
                "id": "license-verify-undo",
                "kind": "method_body",
                "class": "sample/License",
                "method": "verify",
                "descriptor": "()Z",
                "pattern": "04ac",
                "replacement": original["code_hex"],
                "max_stack": original["max_stack"],
                "max_locals": original["max_locals"],
                # The original body contains an ifeq branch, so pre-flight
                # refuses it unless Code attributes are kept.
                "keep_code_attributes": True,
            }
        ],
    )
    restored = tmp_path / "restored.jar"
    undo_result = patch.patch_jar(patched, undo_rules, restored)
    assert undo_result["ok"] is True
    assert undo_result["applied_count"] == 1
    assert undo_result["applied"][0]["original"]["code_hex"] == "04ac"
    assert undo_result["applied"][0]["patched"]["code_hex"] == VERIFY_HEX

    # The recorded original restores the exact code bytes. The first patch
    # dropped the old StackMapTable, so the restored body keeps the drop
    # (no JVM verify run here; the body round-trips in the class parser).
    with zipfile.ZipFile(restored) as zf:
        parsed = classfile.parse_class(zf.read("sample/License.class"))
    method = next(f for f in parsed.methods if f[0] == "verify")
    assert method[1] == "()Z"
    assert parsed.strings.count("unlicensed copy") == 1


# ── string constant rewriting ─────────────────────────────────────────────


def test_string_constant_patch_changes_runtime_output(tmp_path: Path) -> None:
    rules = _write_rules(
        tmp_path / "strings.json",
        [
            {
                "id": "license-describe-text",
                "kind": "string_constant",
                "class": "sample.License",
                "from": "unlicensed copy",
                "to": "patched-copy-ok",
            }
        ],
    )
    out = tmp_path / "strings.jar"
    result = patch.patch_jar(PLAIN_JAR, rules, out)
    assert result["ok"] is True
    assert result["applied_count"] == 1
    applied = result["applied"][0]
    assert applied["kind"] == "string_constant"
    assert applied["entry"] == "sample/License.class"
    assert applied["occurrences"] == 1
    assert applied["original"]["value"] == "unlicensed copy"
    assert applied["original"]["constant_pool_indices"]
    assert applied["patched"]["value"] == "patched-copy-ok"
    assert result["changed_classes"] == 1

    with zipfile.ZipFile(out) as zf:
        parsed = classfile.parse_class(zf.read("sample/License.class"))
    assert "patched-copy-ok" in parsed.strings
    assert "unlicensed copy" not in parsed.strings
    assert "bench-salt-2026" in parsed.strings

    if not JAVA:
        pytest.skip("java executable not found")
    run = _run_jar(out, "guest", "bad")
    assert run.returncode == 0, run.stderr
    assert "license=patched-copy-ok" in run.stdout
    assert "status=unlicensed" in run.stdout


def _duplicated_string_jar(tmp_path: Path) -> Path:
    """Copy plain sample.jar with an extra CONSTANT_String for 'unlicensed copy'."""
    with zipfile.ZipFile(PLAIN_JAR) as zf:
        raw = zf.read("sample/License.class")
        entries = [(info, zf.read(info)) for info in zf.infolist()]
    cls = patch._parse_class(raw)
    target = next(
        i
        for i, entry in enumerate(cls.pool)
        if entry is not None
        and entry[0] == patch.CP_STRING
        and patch._decode_utf8_entry(cls.pool, entry[1]) == "unlicensed copy"
    )
    utf8_index = cls.pool[target][1]
    cls.pool.append((patch.CP_STRING, utf8_index))
    rebuilt = patch._write_class(cls)
    jar = tmp_path / "dupstring.jar"
    with zipfile.ZipFile(jar, "w", zipfile.ZIP_DEFLATED) as zout:
        for info, data in entries:
            if info.is_dir():
                continue
            zout.writestr(
                info.filename,
                rebuilt if info.filename == "sample/License.class" else data,
            )
    return jar


def test_string_rule_limit_and_unicode_roundtrip(tmp_path: Path) -> None:
    jar = _duplicated_string_jar(tmp_path)
    rules = _write_rules(
        tmp_path / "limit.json",
        [
            {
                "id": "limit-one",
                "kind": "string_constant",
                "from": "unlicensed copy",
                "to": "caf\u00e9-\u2713",
                "limit": 1,
            }
        ],
    )
    out = tmp_path / "limit-one.jar"
    result = patch.patch_jar(jar, rules, out)
    assert result["ok"] is True
    assert result["status"] == "applied"
    assert result["applied_count"] == 1
    assert result["missed_count"] == 0
    # The second occurrence was left alone by design: skipped, not missed.
    assert result["skipped_count"] == 1
    assert result["skipped"][0]["reason"] == "limit_reached"
    assert result["skipped"][0]["outcome"] == "skipped"
    assert result["skipped"][0]["remaining"] == 1
    assert result["skipped"][0]["limit"] == 1
    assert result["applied"][0]["occurrences"] == 1
    assert result["applied"][0]["class"] == "sample/License"
    with zipfile.ZipFile(out) as zf:
        parsed = classfile.parse_class(zf.read("sample/License.class"))
    assert parsed.strings.count("caf\u00e9-\u2713") == 1
    assert parsed.strings.count("unlicensed copy") == 1

    # A second pass catches the remaining copy (limit 2 caps at the two present).
    rules2 = _write_rules(
        tmp_path / "limit2.json",
        [
            {
                "id": "limit-both",
                "kind": "string_constant",
                "from": "unlicensed copy",
                "to": "second-copy",
                "limit": 2,
            }
        ],
    )
    out2 = tmp_path / "limit-two.jar"
    result2 = patch.patch_jar(out, rules2, out2)
    assert result2["ok"] is True
    assert result2["missed_count"] == 0
    assert result2["skipped_count"] == 0
    assert result2["applied"][0]["occurrences"] == 1
    with zipfile.ZipFile(out2) as zf:
        parsed2 = classfile.parse_class(zf.read("sample/License.class"))
    assert "unlicensed copy" not in parsed2.strings


# ── matching, skipping, errors ────────────────────────────────────────────


def test_pattern_mismatch_and_missing_targets_are_missed(tmp_path: Path) -> None:
    rules = _write_rules(
        tmp_path / "skips.json",
        [
            {
                "id": "no-class",
                "kind": "method_body",
                "class": "sample/Missing",
                "method": "verify",
                "descriptor": "()Z",
                "replacement": "04ac",
            },
            {
                "id": "no-method",
                "kind": "method_body",
                "class": "sample/License",
                "method": "nope",
                "descriptor": "()Z",
                "replacement": "04ac",
            },
            {
                "id": "wrong-pattern",
                "kind": "method_body",
                "class": "sample/License",
                "method": "verify",
                "descriptor": "()Z",
                "pattern": "00",
                "replacement": "04ac",
            },
            {
                "id": "no-string",
                "kind": "string_constant",
                "class": "sample.License",
                "from": "not in class",
                "to": "whatever",
            },
        ],
    )
    out = tmp_path / "none.jar"
    result = patch.patch_jar(PLAIN_JAR, rules, out)
    # Nothing applied because every target was wrong: not a success.
    assert result["ok"] is False
    assert result["status"] == "missed"
    assert result["applied_count"] == 0
    assert result["missed_count"] == 4
    assert result["skipped_count"] == 0
    assert result["error_count"] == 0
    assert result["changed_classes"] == 0
    assert result["patched_jar"] is None
    assert result["patched_sha256"] is None
    assert not out.exists()
    reasons = [s["reason"] for s in result["skipped"]]
    assert reasons == [
        "class_not_found",
        "method_not_found",
        "pattern_mismatch",
        "no_match",
    ]
    assert [s["outcome"] for s in result["skipped"]] == ["missed"] * 4
    assert [m["rule"] for m in result["missed"]] == [
        "no-class",
        "no-method",
        "wrong-pattern",
        "no-string",
    ]
    mismatch = result["skipped"][2]
    assert mismatch["actual"]["code_hex"] == VERIFY_HEX
    assert mismatch["expected"]["code_hex"] == "00"


@pytest.mark.parametrize(
    "rule",
    [
        {
            "id": "miss-class",
            "kind": "method_body",
            "class": "sample/Missing",
            "method": "verify",
            "descriptor": "()Z",
            "replacement": "04ac",
        },
        {
            "id": "miss-entry",
            "kind": "method_body",
            "class": "sample/License",
            "entry": "sample/DoesNotExist.class",
            "method": "verify",
            "descriptor": "()Z",
            "replacement": "04ac",
        },
        {
            "id": "miss-method",
            "kind": "method_body",
            "class": "sample/License",
            "method": "nope",
            "descriptor": "()Z",
            "replacement": "04ac",
        },
        {
            "id": "miss-descriptor",
            "kind": "method_body",
            "class": "sample/License",
            "method": "verify",
            "descriptor": "()I",
            "replacement": "04ac",
        },
        {
            "id": "miss-pattern",
            "kind": "method_body",
            "class": "sample/License",
            "method": "verify",
            "descriptor": "()Z",
            "pattern": "2a b4 00 09",
            "replacement": "04ac",
        },
        {
            "id": "miss-string",
            "kind": "string_constant",
            "class": "sample/License",
            "from": "not in class",
            "to": "whatever",
        },
    ],
)
def test_single_miss_is_ok_false(tmp_path: Path, rule: dict[str, Any]) -> None:
    rules = _write_rules(tmp_path / f"{rule['id']}.json", [rule])
    out = tmp_path / f"{rule['id']}.jar"
    result = patch.patch_jar(PLAIN_JAR, rules, out)
    assert result["ok"] is False, rule["id"]
    assert result["status"] == "missed"
    assert result["applied_count"] == 0
    assert result["missed_count"] == 1
    assert result["skipped_count"] == 0
    assert result["error_count"] == 0
    assert result["missed"][0]["rule"] == rule["id"]
    assert result["missed"][0]["outcome"] == "missed"
    assert result["changed_classes"] == 0
    assert result["patched_jar"] is None
    assert not out.exists()


def test_zero_rules_is_empty_not_ok(tmp_path: Path) -> None:
    rules = _write_rules(tmp_path / "empty.json", [])
    out = tmp_path / "empty.jar"
    result = patch.patch_jar(PLAIN_JAR, rules, out)
    assert result["ok"] is False
    assert result["status"] == "empty"
    assert result["rules"]["count"] == 0
    assert result["applied_count"] == 0
    assert result["missed_count"] == 0
    assert result["skipped_count"] == 0
    assert result["error_count"] == 0
    assert result["changed_classes"] == 0
    assert result["patched_jar"] is None
    assert not out.exists()


def test_optional_rule_miss_is_skipped_by_design(tmp_path: Path) -> None:
    rules = _write_rules(
        tmp_path / "optional.json",
        [
            {
                "id": "optional-absent",
                "kind": "method_body",
                "class": "sample/Missing",
                "method": "verify",
                "descriptor": "()Z",
                "replacement": "04ac",
                "optional": True,
            },
            {
                "id": "optional-pattern",
                "kind": "method_body",
                "class": "sample/License",
                "method": "verify",
                "descriptor": "()Z",
                "pattern": "00",
                "replacement": "04ac",
                "optional": True,
            },
        ],
    )
    out = tmp_path / "optional.jar"
    result = patch.patch_jar(PLAIN_JAR, rules, out)
    assert result["ok"] is True
    assert result["status"] == "noop"
    assert result["applied_count"] == 0
    assert result["missed_count"] == 0
    assert result["skipped_count"] == 2
    assert result["missed"] == []
    assert [s["outcome"] for s in result["skipped"]] == ["skipped", "skipped"]
    assert [s["reason"] for s in result["skipped"]] == ["class_not_found", "pattern_mismatch"]
    assert result["changed_classes"] == 0
    assert result["patched_jar"] is None
    assert not out.exists()


def test_string_from_equals_to_is_skipped_by_design(tmp_path: Path) -> None:
    rules = _write_rules(
        tmp_path / "nochange.json",
        [
            {
                "id": "same-text",
                "kind": "string_constant",
                "class": "sample.License",
                "from": "unlicensed copy",
                "to": "unlicensed copy",
            }
        ],
    )
    out = tmp_path / "nochange.jar"
    result = patch.patch_jar(PLAIN_JAR, rules, out)
    assert result["ok"] is True
    assert result["status"] == "noop"
    assert result["applied_count"] == 0
    assert result["missed_count"] == 0
    assert result["skipped_count"] == 1
    assert result["skipped"][0]["reason"] == "no_change"
    assert result["skipped"][0]["outcome"] == "skipped"
    assert not out.exists()


def test_mixed_applied_and_missed_writes_applied_subset_but_not_ok(tmp_path: Path) -> None:
    rules = _write_rules(
        tmp_path / "mixed-outcomes.json",
        [
            {
                "id": "applies",
                "kind": "method_body",
                "class": "sample/License",
                "method": "verify",
                "descriptor": "()Z",
                "replacement": "04ac",
                "max_stack": 1,
                "max_locals": 1,
            },
            {
                "id": "misses",
                "kind": "method_body",
                "class": "sample/License",
                "method": "nope",
                "descriptor": "()Z",
                "replacement": "04ac",
            },
        ],
    )
    out = tmp_path / "mixed.jar"
    result = patch.patch_jar(PLAIN_JAR, rules, out)
    assert result["ok"] is False
    assert result["status"] == "missed"
    assert result["applied_count"] == 1
    assert result["missed_count"] == 1
    assert result["skipped_count"] == 0
    assert result["error_count"] == 0
    assert result["applied"][0]["rule"] == "applies"
    assert result["missed"][0]["rule"] == "misses"
    assert result["missed"][0]["reason"] == "method_not_found"
    # The applied subset is still written so the caller can inspect or use it.
    assert result["changed_classes"] == 1
    assert result["changed_entries"] == ["sample/License.class"]
    assert result["patched_jar"] == str(out)
    assert out.is_file()
    assert result["patched_sha256"] == patch.sha256_file(out)


def test_mixed_applied_and_skipped_by_design_is_ok(tmp_path: Path) -> None:
    rules = _write_rules(
        tmp_path / "mixed-skip.json",
        [
            {
                "id": "applies",
                "kind": "method_body",
                "class": "sample/License",
                "method": "verify",
                "descriptor": "()Z",
                "replacement": "04ac",
                "max_stack": 1,
                "max_locals": 1,
            },
            {
                "id": "optional-miss",
                "kind": "method_body",
                "class": "sample/Missing",
                "method": "verify",
                "descriptor": "()Z",
                "replacement": "04ac",
                "optional": True,
            },
        ],
    )
    out = tmp_path / "mixed-skip.jar"
    result = patch.patch_jar(PLAIN_JAR, rules, out)
    assert result["ok"] is True
    assert result["status"] == "applied"
    assert result["applied_count"] == 1
    assert result["missed_count"] == 0
    assert result["skipped_count"] == 1
    assert len(result["skipped"]) == result["missed_count"] + result["skipped_count"]
    assert out.is_file()


def test_invalid_optional_flag_is_a_rule_error(tmp_path: Path) -> None:
    rules = _write_rules(
        tmp_path / "bad-optional.json",
        [
            {
                "id": "bad-optional",
                "kind": "string_constant",
                "from": "a",
                "to": "b",
                "optional": "yes",
            }
        ],
    )
    normalized, _meta, load_errors = patch.load_rules(rules)
    assert normalized[0]["error"] == "optional must be a boolean"
    assert load_errors == [
        {
            "rule": "bad-optional",
            "kind": "string_constant",
            "error": "optional must be a boolean",
        }
    ]


def test_invalid_rules_report_errors_without_losing_valid_rules(tmp_path: Path) -> None:
    rules = _write_rules(
        tmp_path / "mixed.json",
        [
            {
                "id": "good",
                "kind": "method_body",
                "class": "sample/License",
                "method": "verify",
                "descriptor": "()Z",
                "replacement": "04ac",
                "max_stack": 1,
                "max_locals": 1,
            },
            {"id": "bad-kind", "kind": "teleport"},
            {
                "id": "bad-hex",
                "kind": "method_body",
                "class": "sample/License",
                "method": "verify",
                "descriptor": "()Z",
                "replacement": "zz",
            },
            {
                "id": "missing-descriptor",
                "kind": "method_body",
                "class": "sample/License",
                "method": "verify",
                "replacement": "04ac",
            },
            {
                "id": "good",
                "kind": "string_constant",
                "from": "a",
                "to": "b",
            },
        ],
    )
    out = tmp_path / "mixed.jar"
    result = patch.patch_jar(PLAIN_JAR, rules, out)
    assert result["ok"] is False
    assert result["status"] == "error"
    assert result["error_count"] == 4
    assert result["rules"]["count"] == 5
    assert result["applied_count"] == 1
    assert result["missed_count"] == 0
    assert result["skipped_count"] == 0
    assert result["applied"][0]["rule"] == "good"
    _normalized, _meta, load_errors = patch.load_rules(rules)
    assert [e["rule"] for e in load_errors] == [
        "bad-kind",
        "bad-hex",
        "missing-descriptor",
        "good",
    ]
    assert result["errors"] == load_errors
    assert result["changed_classes"] == 1
    assert out.is_file()
    failed_ids = [e["rule"] for e in result["errors"]]
    assert failed_ids == ["bad-kind", "bad-hex", "missing-descriptor", "good"]
    assert any("unknown kind" in e["error"] for e in result["errors"])
    assert any("hex" in e["error"] for e in result["errors"])
    assert any("descriptor" in e["error"] for e in result["errors"])
    assert any("duplicate" in e["error"] for e in result["errors"])


def test_unsupported_schema_is_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "schema2.json"
    bad.write_text(json.dumps({"schema": 2, "rules": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="schema"):
        patch.load_rules(bad)


def test_explicit_entry_targets_only_that_jar_entry(tmp_path: Path) -> None:
    versioned = "META-INF/versions/9/sample/License.class"
    with (
        zipfile.ZipFile(PLAIN_JAR) as zin,
        zipfile.ZipFile(tmp_path / "mr.jar", "w", zipfile.ZIP_DEFLATED) as zout,
    ):
        for info in zin.infolist():
            if info.is_dir():
                continue
            data = zin.read(info)
            zout.writestr(info.filename, data)
            if info.filename == "sample/License.class":
                zout.writestr(versioned, data)
    rules = _write_rules(
        tmp_path / "entry.json",
        [
            {
                "id": "versioned-only",
                "kind": "method_body",
                "class": "sample/License",
                "entry": versioned,
                "method": "verify",
                "descriptor": "()Z",
                "replacement": "04ac",
                "max_stack": 1,
                "max_locals": 1,
            }
        ],
    )
    out = tmp_path / "mr-patched.jar"
    result = patch.patch_jar(tmp_path / "mr.jar", rules, out)
    assert result["ok"] is True
    assert result["changed_entries"] == [versioned]
    with zipfile.ZipFile(tmp_path / "mr.jar") as a, zipfile.ZipFile(out) as b:
        base_a = a.read("sample/License.class")
        assert b.read("sample/License.class") == base_a
        assert b.read(versioned) != a.read(versioned)


# ── CLI ───────────────────────────────────────────────────────────────────


def test_cli_patch_json_artifact_and_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from xtraxlib import cli

    monkeypatch.setattr(paths, "RUNS_ROOT", tmp_path / "runs")
    monkeypatch.setattr(paths, "CACHE_ROOT", tmp_path / "cache")
    out_json = tmp_path / "patch.json"
    out_jar = tmp_path / "out" / "p.jar"
    rc = cli.main(
        [
            "--out",
            str(out_json),
            "patch",
            str(PLAIN_JAR),
            "--rules",
            str(ORACLE_RULES),
            "--output",
            str(out_jar),
        ]
    )
    assert rc == 0
    first = json.loads(out_json.read_text(encoding="utf-8"))
    assert first["stage"] == "patch"
    assert first["cached"] is False
    assert first["ok"] is True
    assert first["patched_jar"] == str(out_jar.resolve())
    assert out_jar.is_file()
    work_artifact = paths.jar_work_dir(first["sha256"]) / "patch.json"
    assert work_artifact.is_file()
    assert (
        json.loads(work_artifact.read_text(encoding="utf-8"))["patched_sha256"]
        == first["patched_sha256"]
    )
    capsys.readouterr()

    # Second run hits the cache and materializes the artifact at a new path.
    out_jar2 = tmp_path / "out2" / "p2.jar"
    rc2 = cli.main(
        [
            "patch",
            str(PLAIN_JAR),
            "--rules",
            str(ORACLE_RULES),
            "--output",
            str(out_jar2),
        ]
    )
    assert rc2 == 0
    second = json.loads(capsys.readouterr().out)
    assert second["stage"] == "patch"
    assert second["cached"] is True
    assert second["ok"] is True
    assert second["patched_jar"] == str(out_jar2.resolve())
    assert second["patched_sha256"] == first["patched_sha256"]
    assert out_jar2.is_file()
    assert patch.sha256_file(out_jar2) == first["patched_sha256"]
    slot_artifact = paths.jar_cache_dir(first["sha256"]) / "patch" / "patched.jar"
    assert slot_artifact.is_file()


def test_cli_patch_missing_rules_exits_1_with_json_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from xtraxlib import cli

    rc = cli.main(
        [
            "patch",
            str(PLAIN_JAR),
            "--rules",
            str(tmp_path / "missing-rules.json"),
            "--no-cache",
        ]
    )
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["stage"] == "patch"
    assert "rules file not found" in payload["error"]


def _signed_copy(src: Path, dst: Path) -> Path:
    import zipfile

    with zipfile.ZipFile(src, "r") as zin, zipfile.ZipFile(dst, "w") as zout:
        for info in zin.infolist():
            zout.writestr(info.filename, zin.read(info.filename))
        zout.writestr("META-INF/TEST.SF", "Signature-Version: 1.0\n")
        zout.writestr("META-INF/TEST.RSA", b"\x30\x82\x00\x00")
        zout.writestr("META-INF/versions/9/IGNORED.SF", b"nested")
    return dst


def test_patch_reports_signature_invalidation_and_warns(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    signed = _signed_copy(PLAIN_JAR, tmp_path / "signed.jar")
    out = tmp_path / "signed-patched.jar"
    result = patch.patch_jar(signed, ORACLE_RULES, out)
    assert result["status"] == "applied"
    assert result["signature_entries"] == ["META-INF/TEST.SF", "META-INF/TEST.RSA"]
    assert result["signature_invalidated"] is True
    err = capsys.readouterr().err
    assert "warning: jar is signed" in err
    assert "META-INF/TEST.SF" in err and "META-INF/TEST.RSA" in err
    assert out.is_file()


def test_patch_unsigned_jar_has_no_signature_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "unsigned-patched.jar"
    result = patch.patch_jar(PLAIN_JAR, ORACLE_RULES, out)
    assert result["signature_invalidated"] is False
    assert result["signature_entries"] == []
    assert capsys.readouterr().err == ""


def test_patch_signed_jar_with_no_change_not_invalidated(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    signed = _signed_copy(PLAIN_JAR, tmp_path / "signed-unchanged.jar")
    rules = tmp_path / "optional-miss.json"
    rules.write_text(
        json.dumps(
            {
                "schema": 1,
                "name": "optional miss",
                "rules": [
                    {
                        "id": "nothing",
                        "kind": "string_constant",
                        "class": "sample/License",
                        "entry": "sample/License.class",
                        "from": "this string does not exist",
                        "to": "x",
                        "optional": True,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    result = patch.patch_jar(signed, rules, tmp_path / "unchanged-out.jar")
    assert result["signature_entries"] == ["META-INF/TEST.SF", "META-INF/TEST.RSA"]
    assert result["signature_invalidated"] is False
    assert result["patched_jar"] is None
    assert capsys.readouterr().err == ""
