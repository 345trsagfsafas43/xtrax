"""Ed25519 manifest verification, staged install, rollback and selftest."""

from __future__ import annotations

import copy
import hashlib
from pathlib import Path

from xtraxlib import updater


def test_rfc8032_vector() -> None:
    seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    )
    pub = updater.public_key_from_seed(seed)
    assert (
        pub.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    )
    sig = updater.ed25519_sign(seed, b"")
    assert sig.hex() == (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert updater.ed25519_verify(pub, b"", sig)
    assert not updater.ed25519_verify(pub, b"tamper", sig)
    assert not updater.ed25519_verify(pub, b"", sig[:-1] + b"\x00")


def _manifest(version: str, payload: bytes) -> dict:
    return {
        "schema": updater.SCHEMA_VERSION,
        "version": version,
        "components": {
            "driver": {
                "version": version,
                "url": f"https://example.invalid/xtrax-{version}.exe",
                "sha256": hashlib.sha256(payload).hexdigest(),
                "size": len(payload),
            }
        },
    }


def test_manifest_roundtrip_and_tamper(tmp_path: Path) -> None:
    seed = hashlib.sha256(b"xtrax-test-key").digest()
    pub = updater.public_key_from_seed(seed).hex()
    signed = updater.sign_manifest(_manifest("0.2.0", b"driver"), seed)
    result = updater.verify_manifest(signed, pub)
    assert result["ok"] is True
    assert result["version"] == "0.2.0"
    assert result["components"]["driver"]["size"] == 6

    tampered = copy.deepcopy(signed)
    tampered["components"]["driver"]["size"] = 7
    assert updater.verify_manifest(tampered, pub)["ok"] is False
    assert updater.verify_manifest(signed, "00" * 32)["ok"] is False
    assert updater.verify_manifest({"version": "1"}, pub)["ok"] is False


def test_stage_install_change_and_rollback(tmp_path: Path) -> None:
    seed = hashlib.sha256(b"xtrax-test-key-2").digest()
    pub = updater.public_key_from_seed(seed).hex()
    root = tmp_path / "root"
    payload_dir = tmp_path / "payloads"
    payload_dir.mkdir()

    first = updater.verify_manifest(
        updater.sign_manifest(_manifest("0.1.0", b"driver-one"), seed), pub
    )
    assert first["ok"]
    (payload_dir / "driver").write_bytes(b"driver-one")
    installed_first = updater.install_payloads(root, first, payload_dir)
    assert installed_first["ok"]
    assert (root / "current.json").is_file()
    assert (root / "versions" / "0.1.0" / "driver").read_bytes() == b"driver-one"

    second = updater.verify_manifest(
        updater.sign_manifest(_manifest("0.2.0", b"driver-two"), seed), pub
    )
    changes = updater.changed_components(second, root)
    assert changes["changes"] == ["driver"]
    (payload_dir / "driver").write_bytes(b"driver-two")
    installed_second = updater.install_payloads(
        root, dict(second, changed=changes["changes"]), payload_dir
    )
    assert installed_second["ok"]
    assert updater.current_state(root)["current"]["version"] == "0.2.0"

    rolled = updater.rollback(root)
    assert rolled["ok"]
    assert rolled["version"] == "0.1.0"
    assert (root / "versions" / "0.1.0" / "driver").read_bytes() == b"driver-one"


def test_digest_mismatch_leaves_current_untouched(tmp_path: Path) -> None:
    seed = hashlib.sha256(b"xtrax-test-key-3").digest()
    pub = updater.public_key_from_seed(seed).hex()
    root = tmp_path / "root"
    first = updater.verify_manifest(
        updater.sign_manifest(_manifest("0.1.0", b"good"), seed), pub
    )
    assert updater.install_payloads(root, first, {"driver": b"good"})["ok"]

    second = updater.verify_manifest(
        updater.sign_manifest(_manifest("0.2.0", b"expected"), seed), pub
    )
    bad = updater.install_payloads(root, second, {"driver": b"wrong___"})
    assert bad["ok"] is False
    assert "sha256 mismatch" in bad["error"]
    assert updater.current_state(root)["current"]["version"] == "0.1.0"
    assert not (root / "versions" / "0.2.0").exists()


def test_size_mismatch_and_fetch_rejection(tmp_path: Path) -> None:
    seed = hashlib.sha256(b"xtrax-test-key-4").digest()
    pub = updater.public_key_from_seed(seed).hex()
    verified = updater.verify_manifest(
        updater.sign_manifest(_manifest("0.2.0", b"12345"), seed), pub
    )
    bad = updater.install_payloads(tmp_path / "root", verified, {"driver": b"1234"})
    assert bad["ok"] is False
    assert "size" in bad["error"]

    assert updater.fetch_manifest("http://example.invalid/m.json", pub)["ok"] is False
    assert updater.load_verified_manifest(tmp_path / "missing.json", pub)["ok"] is False


def test_selftest_passes() -> None:
    result = updater.selftest()
    assert result["ok"] is True
    assert result["passed"] == result["total"] >= 10


def test_updates_disabled_env() -> None:
    assert updater.updates_disabled({updater.UPDATE_ENV: "1"})
    assert updater.updates_disabled({updater.UPDATE_ENV: "true"})
    assert not updater.updates_disabled({})
