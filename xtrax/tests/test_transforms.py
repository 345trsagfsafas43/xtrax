"""Self-checks for the transform inventory in ``xtraxlib.transforms``."""

from __future__ import annotations

import subprocess
import zipfile
from pathlib import Path
from typing import Any

import pytest

from xtraxlib import fingerprint, paths, transforms

JDK21 = Path(r"C:\Program Files\Eclipse Adoptium\jdk-21.0.13.10002-hotspot\bin")


def _jar(name: str) -> Path:
    p = paths.ROOT / "corpus" / name
    if not p.is_file():
        pytest.skip(f"corpus jar missing: {p}")
    return p


def _fixture(name: str) -> Path:
    p = paths.ROOT / "tools" / "fixtures" / name
    if not p.is_file():
        pytest.skip(f"fixture jar missing: {p}")
    return p


def _detected_ids(result: dict[str, Any]) -> set[str]:
    return {entry["id"] for entry in result["detected"]}


def test_fake_archive_prepend_detected(tmp_path: Path) -> None:
    """Wave two: Ambien RedHerring — a decoy zip prepended before the real
    jar. zipfile hides it (concat-adjusted offsets); the detector reports
    the raw first-header offset. A clean jar must read 0."""
    import io

    plain = _jar("plain/sample.jar").read_bytes()
    decoy_buf = io.BytesIO()
    with zipfile.ZipFile(decoy_buf, "w") as zf:
        zf.writestr("DECOY.txt", "fake jar, nothing real here" * 4)
    fake = tmp_path / "fake.jar"
    fake.write_bytes(decoy_buf.getvalue() + plain)
    result = transforms.analyze(fake)
    assert result["counts"]["fake_archive_prepend_bytes"] > 0
    assert "fake-archive-prepend" in _detected_ids(result)
    clean = transforms.analyze(_jar("plain/sample.jar"))
    assert clean["counts"]["fake_archive_prepend_bytes"] == 0
    assert "fake-archive-prepend" not in _detected_ids(clean)


def test_native_transpiled_methods_detected(tmp_path: Path) -> None:
    """Wave four: JNIC/JVMTP shape — many native methods + loadLibrary.
    Ordinary JNI libraries must stay below the density gate."""
    src = tmp_path / "NativeProbe.java"
    body = "public class NativeProbe {\n"
    body += '  static { System.loadLibrary("probe"); }\n'
    for i in range(12):
        body += f"  public native int n{i}();\n"
    body += "  public static int plain() { return 1; }\n"
    body += "}\n"
    src.write_text(body)
    classes = tmp_path / "nc"
    classes.mkdir()
    subprocess.run(
        [str(JDK21 / "javac.exe"), "-d", str(classes), str(src)],
        check=True,
        capture_output=True,
        timeout=120,
    )
    jar = _compile_probe_jar(tmp_path, classes, "NativeProbe")
    result = transforms.analyze(jar)
    assert result["counts"]["native_methods"] >= 10
    assert "native-transpiled-methods" in _detected_ids(result)


def test_param_key_randomization_detected(tmp_path: Path) -> None:
    """Wave five: ZKM MethodKeyInjector shape — static long field XOR-folded
    with an ldc2_w constant into a local at method entry. Four witnessed
    methods in one class must fire; libraries read zero (suite-wide)."""
    src = tmp_path / "ParamProbe.java"
    src.write_text(
        "public class ParamProbe {\n"
        "  static long KEY = 0x1234L;\n"
        "  static long K2 = 0xABCDL;\n"
        "  public static long m1() { long k = KEY ^ 0x55AA55AAL; return k; }\n"
        "  public static long m2() { long k = K2 ^ 0x99CC99CCL; return k; }\n"
        "  public static long m3() { long k = KEY ^ 0x11111111L; return k; }\n"
        "  public static long m4() { long k = K2 ^ 0x22222222L; return k; }\n"
        "}\n"
    )
    classes = tmp_path / "pc"
    classes.mkdir()
    subprocess.run(
        [str(JDK21 / "javac.exe"), "-d", str(classes), str(src)],
        check=True,
        capture_output=True,
        timeout=120,
    )
    jar = _compile_probe_jar(tmp_path, classes, "ParamProbe")
    result = transforms.analyze(jar)
    assert result["counts"]["param_key_methods"] >= 3
    assert "parameter-key-randomization" in _detected_ids(result)


def test_jvmti_runtime_decryption_detected(tmp_path: Path) -> None:
    """Wave four: CodeEncryptor+/JVMTI shape — Instrumentation transformer
    references mean classes arrive decrypted at runtime; dump is the
    recovery path, decompile sees ciphertext."""
    src = tmp_path / "AgentProbe.java"
    src.write_text(
        "import java.lang.instrument.Instrumentation;\n"
        "public class AgentProbe {\n"
        "  public static void hook(Instrumentation inst) { inst.addTransformer(null, true); }\n"
        "}\n"
    )
    classes = tmp_path / "ac"
    classes.mkdir()
    subprocess.run(
        [str(JDK21 / "javac.exe"), "-d", str(classes), str(src)],
        check=True,
        capture_output=True,
        timeout=120,
    )
    jar = _compile_probe_jar(tmp_path, classes, "AgentProbe")
    result = transforms.analyze(jar)
    assert result["counts"]["jvmti_agent_refs"] >= 1
    assert "jvmti-runtime-decryption" in _detected_ids(result)


def _compile_probe_jar(tmp_path: Path, classes: Path, class_name: str) -> Path:
    jar_path = tmp_path / f"{class_name}.jar"
    with zipfile.ZipFile(jar_path, "w") as zf:
        zf.write(classes / f"{class_name}.class", f"{class_name}.class")
    return jar_path


def test_plain_sample_has_no_transforms() -> None:
    result = transforms.analyze(_jar("plain/sample.jar"))
    assert result["version"] == 1
    assert result["verdict"]["family"] == "none"
    assert result["verdict"]["score"] == 0
    assert result["verdict"]["confidence"] == 0.0
    assert result["detected"] == []


def test_branchlock_sample_is_generic_obfuscated() -> None:
    result = transforms.analyze(_jar("branchlock/sample-bl.jar"))
    assert result["verdict"]["family"] == "generic-obfuscated"
    assert result["verdict"]["score"] >= result["verdict"]["threshold"]
    expected = {"control-flow-flattening", "anti-decompile", "junk-dead-blocks"}
    assert expected <= _detected_ids(result)


def _compile_probe(tmp_path: Path, name: str, source: str) -> Path:
    src = tmp_path / f"{name}.java"
    src.write_text(source)
    classes = tmp_path / f"{name}-classes"
    classes.mkdir()
    subprocess.run(
        [str(JDK21 / "javac.exe"), "--release", "21", "-d", str(classes), str(src)],
        check=True,
        capture_output=True,
        timeout=120,
    )
    jar_path = tmp_path / f"{name}.jar"
    with zipfile.ZipFile(jar_path, "w") as zf:
        zf.write(classes / f"{name}.class", f"{name}.class")
    return jar_path


@pytest.mark.skipif(not (JDK21 / "javac.exe").is_file(), reason="JDK 21 not present")
def test_string_param_decoder_shape_detected(tmp_path: Path) -> None:
    """ZKM (String,int) char[] helper: transforms' no-object-param rule used
    to hide it; the narrow witness (toCharArray+caload+String([C)) flags it."""
    jar = _compile_probe(
        tmp_path,
        "ProbeB",
        "public class ProbeB {\n"
        "  public static String dec(String s, int k) {\n"
        "    char[] c = s.toCharArray();\n"
        "    for (int i = 0; i < c.length; i++) c[i] = (char)(c[i] ^ k);\n"
        "    return new String(c);\n"
        "  }\n"
        '  public static String use() { return dec("x", 7); }\n'
        "}\n",
    )
    result = transforms.analyze(jar)
    assert result["counts"]["string_decoder_methods"] >= 1


@pytest.mark.skipif(not (JDK21 / "javac.exe").is_file(), reason="JDK 21 not present")
def test_cached_getter_decoder_shape_detected(tmp_path: Path) -> None:
    """ZKM cached lookup: dec fills a static String[] in <clinit>, get(I)
    loads it with aaload. The getter itself is the extra_shape witness."""
    jar = _compile_probe(
        tmp_path,
        "ProbeD",
        "public class ProbeD {\n"
        "  static String[] CACHE;\n"
        "  static { CACHE = new String[]{ dec(data1(), 7), dec(data2(), 9) }; }\n"
        "  public static String dec(byte[] b, int k) {\n"
        "    char[] c = new char[b.length];\n"
        "    for (int i = 0; i < b.length; i++) c[i] = (char)(b[i] ^ k);\n"
        "    return new String(c);\n"
        "  }\n"
        "  public static String get(int i) { return CACHE[i]; }\n"
        "  static byte[] data1(){ return new byte[]{100,102,100,111,98,99,42,104,105,98}; }\n"
        "  static byte[] data2(){ return\n"
        "      new byte[]{106,104,106,97,108,109,36,125,126,102,36,102,98}; }\n"
        "  public static String use() { return get(1); }\n"
        "}\n",
    )
    result = transforms.analyze(jar)
    assert result["counts"]["string_decoder_methods"] >= 2


def test_skidfuscator_sample_is_generic_obfuscated() -> None:
    result = transforms.analyze(_jar("skidfuscator/sample-skid.jar"))
    assert result["verdict"]["family"] == "generic-obfuscated"
    assert result["verdict"]["score"] >= result["verdict"]["threshold"]
    expected = {
        "control-flow-flattening",
        "encrypted-strings",
        "anti-decompile",
        "string-decoding",
        "junk-dead-blocks",
    }
    assert expected <= _detected_ids(result)


@pytest.mark.parametrize(
    "name",
    [
        "plain/sample.jar",
        "branchlock/sample-bl.jar",
        "skidfuscator/sample-skid.jar",
    ],
)
def test_verdict_shape(name: str) -> None:
    result = transforms.analyze(_jar(name))
    verdict = result["verdict"]
    assert verdict["threshold"] == 0.45
    assert verdict["family"] in ("generic-obfuscated", "none")
    assert isinstance(verdict["label"], str) and verdict["label"]
    assert 0.0 <= verdict["score"] <= 1.0
    assert 0.0 <= verdict["confidence"] <= 1.0
    if verdict["family"] == "none":
        assert verdict["confidence"] == 0.0
        assert verdict["score"] < verdict["threshold"]


def test_result_shape_and_truncated_flag_present() -> None:
    result = transforms.analyze(_jar("plain/sample.jar"))
    assert result["version"] == 1
    assert isinstance(result["truncated"], bool)
    assert result["classes_total"] >= result["classes_scanned"]
    assert result["classes_scanned"] >= 1
    assert isinstance(result["counts"], dict)
    assert isinstance(result["detected"], list)
    assert isinstance(result["samples"], dict)
    for key in (
        "methods_scanned",
        "instructions_scanned",
        "code_bytes_scanned",
    ):
        assert isinstance(result[key], int)


def test_truncated_when_class_budget_exceeded() -> None:
    result = transforms.analyze(_jar("plain/sample.jar"), max_classes=1)
    assert result["truncated"] is True
    assert result["classes_total"] > result["classes_scanned"]


def test_truncated_when_code_budget_exceeded() -> None:
    result = transforms.analyze(
        _jar("skidfuscator/sample-skid.jar"), max_code_bytes=64, max_classes=5000
    )
    assert result["truncated"] is True
    assert result["classes_scanned"] < result["classes_total"]
    assert result["code_bytes_scanned"] <= 64


def test_unreadable_jar_reports_truncated(tmp_path: Path) -> None:
    bogus = tmp_path / "bogus.jar"
    bogus.write_bytes(b"not a zip archive")
    result = transforms.analyze(bogus)
    assert result["truncated"] is True
    assert result["classes_total"] == 0
    assert result["classes_scanned"] == 0
    assert result["verdict"]["family"] == "none"


def test_detected_entries_have_expected_shape() -> None:
    result = transforms.analyze(_jar("skidfuscator/sample-skid.jar"))
    assert result["detected"]
    for entry in result["detected"]:
        assert set(entry) == {"id", "label", "confidence", "weight", "evidence"}
        assert isinstance(entry["label"], str) and entry["label"]
        assert 0.0 <= entry["confidence"] <= 0.99
        assert entry["weight"] > 0
        assert isinstance(entry["evidence"], dict)


def test_fingerprint_scan_plain_is_not_generic() -> None:
    result = fingerprint.scan(_jar("plain/sample.jar"))
    assert result["verdict"]["family"] != "generic-obfuscated"
    transforms_block = result["transforms"]
    assert transforms_block["version"] == 1
    assert transforms_block["verdict"]["family"] == "none"


def test_fingerprint_scan_branchlock_carries_transforms() -> None:
    result = fingerprint.scan(_jar("branchlock/sample-bl.jar"))
    assert "transforms" in result
    transforms_block = result["transforms"]
    assert isinstance(transforms_block, dict)
    assert transforms_block["version"] == 1
    assert transforms_block["verdict"]["family"] == "generic-obfuscated"


@pytest.mark.parametrize(
    ("filename", "max_score"),
    [
        ("asm-9.7.1.jar", 0.0),
        ("guava-33.4.0-jre.jar", 0.25),
        ("kotlin-stdlib-2.1.0.jar", 0.25),
        ("neoforge-21.1.72-universal.jar", 0.25),
        ("fabric-loader-0.16.10.jar", 0.25),
    ],
)
def test_real_lib_fixture_is_none(filename: str, max_score: float) -> None:
    result = transforms.analyze(_fixture(filename))
    assert result["verdict"]["family"] == "none"
    assert result["verdict"]["confidence"] == 0.0
    assert result["verdict"]["score"] <= max_score
    assert result["verdict"]["score"] < result["verdict"]["threshold"]
