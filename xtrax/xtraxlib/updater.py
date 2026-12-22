"""Signed self-update payloads and version switching for xtrax.

The launcher stays small and fixed; a versioned directory holds the driver and
its payload components. Updates are fetched as a JSON manifest signed with
Ed25519, every component is verified against its SHA-256 and size, files are
staged in a fresh directory, and only then is ``current.json`` swapped
atomically. The previous pointer is kept in ``previous.json`` for rollback.

Everything here is stdlib only. Signature verification is RFC 8032 with
extended twisted-Edwards coordinates (pure integer arithmetic, no native
elliptic curve dependency).

CLI::

    python -m xtraxlib.updater selftest
    python -m xtraxlib.updater verify <manifest.json> <public-key-hex>
    python -m xtraxlib.updater stage <manifest.json> <public-key-hex> <payload-dir> <root>
    python -m xtraxlib.updater rollback <root>
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any, Optional

SCHEMA_VERSION = 1
MAX_MANIFEST_BYTES = 1 << 20
MAX_COMPONENT_BYTES = 2 << 30
UPDATE_ENV = "XTRAX_NO_UPDATE"

# ── Ed25519 (RFC 8032) ────────────────────────────────────────────────

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


def _xor_parity(x: int, y: int) -> int:
    return (x - y) % 2


def _recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1) % _P
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if _xor_parity(x, 0) != sign:
        x = _P - x
    return x


def _point_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = t1 * 2 * _D * t2 % _P
    d = z1 * 2 * z2 % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _point_double(p: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, _t1 = p
    a = x1 * x1 % _P
    b = y1 * y1 % _P
    c = 2 * z1 * z1 % _P
    h = (a + b) % _P
    e = (h - (x1 + y1) * (x1 + y1)) % _P
    g = (a - b) % _P
    f = (c + g) % _P
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _scalar_mult(s: int, p: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = (0, 1, 1, 0)
    addend = p
    while s > 0:
        if s & 1:
            result = _point_add(result, addend)
        addend = _point_double(addend)
        s >>= 1
    return result


def _encode_point(p: tuple[int, int, int, int]) -> bytes:
    x, y, z, _t = p
    zi = _inv(z)
    x = x * zi % _P
    y = y * zi % _P
    encoded = y | ((x & 1) << 255)
    return encoded.to_bytes(32, "little")


def _decode_point(raw: bytes) -> Optional[tuple[int, int, int, int]]:
    if len(raw) != 32:
        return None
    value = int.from_bytes(raw, "little")
    y = value & ((1 << 255) - 1)
    sign = (value >> 255) & 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def _base_point() -> tuple[int, int, int, int]:
    by = 4 * _inv(5) % _P
    bx = _recover_x(by, 0)
    if bx is None:
        raise ValueError("base point does not lift")
    return (bx, by, 1, bx * by % _P)


_BASE = _base_point()


def _clamp(scalar: bytes) -> int:
    value = bytearray(scalar)
    value[0] &= 248
    value[31] &= 127
    value[31] |= 64
    return int.from_bytes(value, "little")


def public_key_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    digest = hashlib.sha512(seed).digest()
    a = _clamp(digest[:32])
    return _encode_point(_scalar_mult(a, _BASE))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    digest = hashlib.sha512(seed).digest()
    a = _clamp(digest[:32])
    prefix = digest[32:]
    public = _encode_point(_scalar_mult(a, _BASE))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_bytes = _encode_point(_scalar_mult(r, _BASE))
    k = (
        int.from_bytes(hashlib.sha512(r_bytes + public + message).digest(), "little")
        % _L
    )
    s = (r + k * a) % _L
    return r_bytes + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a = _decode_point(public_key)
    r = _decode_point(signature[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = (
        int.from_bytes(
            hashlib.sha512(signature[:32] + public_key + message).digest(), "little"
        )
        % _L
    )
    left = _encode_point(_scalar_mult(s, _BASE))
    right = _encode_point(_point_add(r, _scalar_mult(k, a)))
    return left == right


# ── Manifest and update mechanics ─────────────────────────────────────

PayloadFetcher = Callable[[str, int], Optional[bytes]]


def canonical_json(obj: dict[str, Any]) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def manifest_body(manifest: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in manifest.items() if k != "signature"}


def sign_manifest(manifest: dict[str, Any], seed: bytes) -> dict[str, Any]:
    signed = copy.deepcopy(manifest)
    signed.pop("signature", None)
    signed["signature"] = base64.b64encode(
        ed25519_sign(seed, canonical_json(manifest_body(signed)))
    ).decode("ascii")
    return signed


def _parse_key(public_key_hex: str) -> Optional[bytes]:
    key = public_key_hex.strip().lower()
    if key.startswith("ed25519:"):
        key = key[len("ed25519:") :]
    if len(key) != 64:
        return None
    try:
        return bytes.fromhex(key)
    except ValueError:
        return None


def _validate_components(body: dict[str, Any]) -> Optional[str]:
    version = body.get("version")
    if not isinstance(version, str) or not version or "/" in version or "\\" in version:
        return "manifest version must be a simple non-empty string"
    if ".." in version or version.startswith("."):
        return "manifest version must not contain path traversal"
    components = body.get("components")
    if not isinstance(components, dict) or not components:
        return "manifest components must be a non-empty object"
    for name, spec in components.items():
        if (
            not isinstance(name, str)
            or not name
            or any(
                c
                not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
                for c in name
            )
        ):
            return f"invalid component name: {name!r}"
        if not isinstance(spec, dict):
            return f"component {name}: spec must be an object"
        url = spec.get("url")
        if not isinstance(url, str) or not url:
            return f"component {name}: missing url"
        digest = str(spec.get("sha256") or "").lower()
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            return f"component {name}: invalid sha256"
        size = spec.get("size")
        if not isinstance(size, int) or size < 0 or size > MAX_COMPONENT_BYTES:
            return f"component {name}: invalid size"
    return None


def verify_manifest(manifest: Any, public_key_hex: str) -> dict[str, Any]:
    """Verify signature + schema, returning an evidence dict (no exception)."""
    if not isinstance(manifest, dict):
        return {"ok": False, "error": "manifest must be a JSON object"}
    signature_b64 = manifest.get("signature")
    if not isinstance(signature_b64, str) or not signature_b64:
        return {"ok": False, "error": "manifest has no signature"}
    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except (ValueError, base64.binascii.Error):
        return {"ok": False, "error": "signature is not valid base64"}
    public_key = _parse_key(public_key_hex)
    if public_key is None:
        return {"ok": False, "error": "public key must be 64 hex characters"}
    body = manifest_body(manifest)
    if not ed25519_verify(public_key, canonical_json(body), signature):
        return {"ok": False, "error": "signature verification failed"}
    if body.get("schema") != SCHEMA_VERSION:
        return {
            "ok": False,
            "error": f"unsupported manifest schema {body.get('schema')!r}",
        }
    schema_error = _validate_components(body)
    if schema_error:
        return {"ok": False, "error": schema_error}
    return {
        "ok": True,
        "error": None,
        "manifest": body,
        "version": body["version"],
        "components": {
            name: {
                "version": spec.get("version"),
                "sha256": str(spec["sha256"]).lower(),
                "size": int(spec["size"]),
            }
            for name, spec in body["components"].items()
        },
    }


def updates_disabled(env: Optional[dict[str, str]] = None) -> bool:
    source = os.environ if env is None else env
    return str(source.get(UPDATE_ENV, "")).strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def fetch_manifest(
    url: str,
    public_key_hex: str,
    *,
    timeout: int = 15,
    opener: Optional[Callable[..., Any]] = None,
) -> dict[str, Any]:
    """Fetch and verify a remote manifest. HTTPS only; size bounded."""
    if not url.startswith("https://"):
        return {"ok": False, "error": "manifest URL must use https"}
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(url, timeout=timeout) as response:
            raw = response.read(MAX_MANIFEST_BYTES + 1)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"ok": False, "error": f"fetch failed: {type(exc).__name__}: {exc}"}
    if len(raw) > MAX_MANIFEST_BYTES:
        return {"ok": False, "error": "manifest exceeds size limit"}
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return {"ok": False, "error": f"manifest is not JSON: {exc}"}
    return verify_manifest(manifest, public_key_hex)


def load_verified_manifest(path: Path, public_key_hex: str) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return {"ok": False, "error": f"cannot read manifest: {exc}"}
    if len(raw) > MAX_MANIFEST_BYTES:
        return {"ok": False, "error": "manifest exceeds size limit"}
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return {"ok": False, "error": f"manifest is not JSON: {exc}"}
    return verify_manifest(manifest, public_key_hex)


def _read_json(path: Path) -> Optional[dict[str, Any]]:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp-{os.getpid()}")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def current_state(root: Path) -> dict[str, Any]:
    current = _read_json(root / "current.json")
    if current is None:
        return {"ok": False, "error": "no current.json in update root"}
    version = current.get("version")
    directory = root / "versions" / str(version)
    if not isinstance(version, str) or not directory.is_dir():
        return {
            "ok": False,
            "error": f"installed version directory missing: {version!r}",
        }
    return {"ok": True, "error": None, "current": current, "directory": directory}


def changed_components(manifest_result: dict[str, Any], root: Path) -> dict[str, Any]:
    """Compare verified manifest components with the installed pointer."""
    if not manifest_result.get("ok"):
        return {"ok": False, "error": manifest_result.get("error"), "changes": []}
    current = _read_json(root / "current.json") or {}
    installed = (
        current.get("components") if isinstance(current.get("components"), dict) else {}
    )
    changes: list[str] = []
    for name, spec in manifest_result["components"].items():
        old = installed.get(name) if isinstance(installed.get(name), dict) else {}
        if old.get("sha256") != spec.get("sha256") or old.get("size") != spec.get(
            "size"
        ):
            changes.append(name)
    if current.get("version") != manifest_result["version"] and not changes:
        changes = list(manifest_result["components"])
    return {
        "ok": True,
        "error": None,
        "changes": changes,
        "current_version": current.get("version"),
        "target_version": manifest_result["version"],
        "update_available": bool(changes),
    }


def _resolve_payload(payload: Any, name: str, spec: dict[str, Any]) -> Optional[bytes]:
    """Resolve a component payload from a parsed manifest result + payload map/dir."""
    # Accept either {name: bytes} or a directory containing files named
    # after the component or the URL basename.
    if isinstance(payload, dict):
        data = payload.get(name)
        if isinstance(data, (bytes, bytearray)):
            return bytes(data)
        path = payload.get(name)
        if isinstance(path, (str, Path)):
            try:
                return Path(path).read_bytes()
            except OSError:
                return None
    if isinstance(payload, (str, Path)):
        base = str(spec.get("url") or "").rsplit("/", 1)[-1]
        for candidate in (Path(payload) / name, Path(payload) / base):
            if candidate.is_file():
                try:
                    return candidate.read_bytes()
                except OSError:
                    return None
    return None


def install_payloads(
    root: Path,
    manifest_result: dict[str, Any],
    payloads: Any,
    *,
    allow_unsigned_result: bool = False,
) -> dict[str, Any]:
    """Verify component bytes, stage a version dir, atomically switch current.

    ``manifest_result`` must be the output of :func:`verify_manifest`.
    ``payloads`` is a directory path (component files named by key or URL
    basename) or a mapping of component name to bytes/Path.
    """
    if not manifest_result.get("ok") and not allow_unsigned_result:
        return {
            "ok": False,
            "error": manifest_result.get("error") or "manifest unverified",
        }
    body = manifest_result.get("manifest") or {}
    version = str(manifest_result.get("version") or body.get("version") or "")
    schema_error = _validate_components(body)
    if schema_error:
        return {"ok": False, "error": schema_error}
    root = root.resolve()
    versions_dir = root / "versions"
    versions_dir.mkdir(parents=True, exist_ok=True)
    final_dir = versions_dir / version
    staging = (
        versions_dir / f".staging-{version}-{os.getpid()}-{int(time.time() * 1000)}"
    )
    staging.mkdir(parents=True, exist_ok=False)
    written: dict[str, Any] = {}
    changed = manifest_result.get("changed")
    try:
        for name in sorted(body["components"]):
            if changed is not None and name not in changed:
                # Reuse the installed file and record its digest.
                old = (final_dir / name) if final_dir.is_dir() else None
                if old is not None and old.is_file():
                    data = old.read_bytes()
                else:
                    data = _resolve_payload(payloads, name, body["components"][name])
            else:
                data = _resolve_payload(payloads, name, body["components"][name])
            if data is None:
                raise ValueError(f"missing payload for component {name}")
            spec = body["components"][name]
            expected_size = int(spec["size"])
            expected_sha = str(spec["sha256"]).lower()
            if len(data) != expected_size:
                raise ValueError(
                    f"{name}: size {len(data)} != manifest {expected_size}"
                )
            digest = hashlib.sha256(data).hexdigest()
            if digest != expected_sha:
                raise ValueError(
                    f"{name}: sha256 mismatch (got {digest[:16]}…, "
                    f"expected {expected_sha[:16]}…)"
                )
            (staging / name).write_bytes(data)
            written[name] = {
                "sha256": digest,
                "size": len(data),
                "version": spec.get("version"),
            }
    except (OSError, ValueError) as exc:
        # Stage never becomes current; remove what this call created.
        for child in staging.iterdir():
            try:
                child.unlink()
            except OSError:
                pass
        try:
            staging.rmdir()
        except OSError:
            pass
        return {"ok": False, "error": str(exc), "written": written}

    # Publish the staged directory. An existing version is replaced only after
    # the new staging directory is complete.
    backup = None
    if final_dir.exists():
        backup = (
            versions_dir / f".old-{version}-{os.getpid()}-{int(time.time() * 1000)}"
        )
        os.replace(final_dir, backup)
    try:
        os.replace(staging, final_dir)
    except OSError as exc:
        if backup is not None and backup.exists():
            try:
                os.replace(backup, final_dir)
            except OSError:
                pass
        return {"ok": False, "error": f"cannot publish version dir: {exc}"}
    if backup is not None:
        for child in backup.iterdir():
            try:
                child.unlink()
            except OSError:
                pass
        try:
            backup.rmdir()
        except OSError:
            pass

    previous = _read_json(root / "current.json")
    new_current = {
        "version": version,
        "components": written,
        "installed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    if previous is not None:
        _write_json_atomic(root / "previous.json", previous)
    _write_json_atomic(root / "current.json", new_current)
    return {
        "ok": True,
        "error": None,
        "version": version,
        "directory": str(final_dir),
        "files": written,
        "changed": sorted(changed) if changed is not None else sorted(written),
        "switched": True,
    }


def rollback(root: Path) -> dict[str, Any]:
    root = root.resolve()
    previous = _read_json(root / "previous.json")
    if previous is None:
        return {"ok": False, "error": "no previous version recorded"}
    version = previous.get("version")
    directory = root / "versions" / str(version)
    if not isinstance(version, str) or not directory.is_dir():
        return {"ok": False, "error": f"previous version dir missing: {version!r}"}
    current = _read_json(root / "current.json")
    if current is not None:
        _write_json_atomic(root / "previous.json", current)
    _write_json_atomic(root / "current.json", previous)
    return {
        "ok": True,
        "error": None,
        "version": version,
        "directory": str(directory),
        "rolled_back": True,
    }


# ── Self-test evidence ────────────────────────────────────────────────


def selftest() -> dict[str, Any]:
    """Run deterministic checks with embedded keys and a throwaway root."""
    checks: dict[str, bool] = {}

    # RFC 8032 test vector 1.
    seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    )
    expected_pub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    expected_sig = (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    pub = public_key_from_seed(seed)
    sig = ed25519_sign(seed, b"")
    checks["rfc8032_vector_pubkey"] = pub.hex() == expected_pub
    checks["rfc8032_vector_signature"] = sig.hex() == expected_sig
    checks["rfc8032_verify"] = ed25519_verify(pub, b"", sig)
    checks["tamper_message_rejected"] = not ed25519_verify(pub, b"x", sig)
    checks["tamper_signature_rejected"] = not ed25519_verify(
        pub, b"", sig[:-1] + bytes([sig[-1] ^ 1])
    )

    # Manifest signing + verification.
    comp_a = b"driver-payload-v2"
    comp_b = b"engine-bundle-v2"
    manifest = {
        "schema": SCHEMA_VERSION,
        "version": "0.2.0",
        "released_at": "2026-12-21T00:00:00Z",
        "components": {
            "driver": {
                "version": "0.2.0",
                "url": "https://example.invalid/xtrax.exe",
                "sha256": hashlib.sha256(comp_a).hexdigest(),
                "size": len(comp_a),
            },
            "engines": {
                "version": "2",
                "url": "https://example.invalid/engines.zip",
                "sha256": hashlib.sha256(comp_b).hexdigest(),
                "size": len(comp_b),
            },
        },
    }
    signed = sign_manifest(manifest, seed)
    verified = verify_manifest(signed, pub.hex())
    checks["manifest_verify"] = bool(verified.get("ok"))
    bad = copy.deepcopy(signed)
    bad["version"] = "9.9.9"
    checks["manifest_tamper_rejected"] = (
        verify_manifest(bad, pub.hex()).get("ok") is False
    )
    checks["manifest_wrong_key_rejected"] = (
        verify_manifest(signed, public_key_from_seed(b"\x01" * 32).hex()).get("ok")
        is False
    )

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "install"
        first = {
            "schema": SCHEMA_VERSION,
            "version": "0.1.0",
            "components": {
                "driver": {
                    "version": "0.1.0",
                    "url": "https://example.invalid/xtrax-0.1.exe",
                    "sha256": hashlib.sha256(b"driver-v1").hexdigest(),
                    "size": len(b"driver-v1"),
                }
            },
        }
        first_verified = verify_manifest(sign_manifest(first, seed), pub.hex())
        first_result = install_payloads(root, first_verified, {"driver": b"driver-v1"})
        checks["install_first"] = bool(first_result.get("ok"))
        second = {
            "schema": SCHEMA_VERSION,
            "version": "0.2.0",
            "components": {
                "driver": {
                    "version": "0.2.0",
                    "url": "https://example.invalid/xtrax-0.2.exe",
                    "sha256": hashlib.sha256(b"driver-v2").hexdigest(),
                    "size": len(b"driver-v2"),
                }
            },
        }
        second_verified = verify_manifest(sign_manifest(second, seed), pub.hex())
        changes = changed_components(second_verified, root)
        checks["change_detection"] = changes.get("changes") == ["driver"]
        second_result = install_payloads(
            root,
            dict(second_verified, changed=changes.get("changes")),
            {"driver": b"driver-v2"},
        )
        checks["install_second"] = bool(second_result.get("ok"))
        checks["current_switched"] = (_read_json(root / "current.json") or {}).get(
            "version"
        ) == "0.2.0"
        # A digest mismatch must leave current pointing at the last good version.
        bad_manifest = copy.deepcopy(second)
        bad_manifest["version"] = "0.3.0"
        bad_manifest["components"]["driver"]["url"] = "https://example.invalid/x"
        bad_manifest["components"]["driver"]["sha256"] = hashlib.sha256(
            b"expected-v3"
        ).hexdigest()
        bad_manifest["components"]["driver"]["size"] = len(b"expected-v3")
        bad_verified = verify_manifest(sign_manifest(bad_manifest, seed), pub.hex())
        bad_result = install_payloads(root, bad_verified, {"driver": b"wrong-v3-xx"})
        checks["digest_mismatch_rejected"] = bad_result.get("ok") is False
        checks["failed_install_keeps_current"] = (
            _read_json(root / "current.json") or {}
        ).get("version") == "0.2.0"
        rolled = rollback(root)
        checks["rollback"] = (
            bool(rolled.get("ok"))
            and (_read_json(root / "current.json") or {}).get("version") == "0.1.0"
        )
        checks["rollback_files_present"] = (
            root / "versions" / "0.1.0" / "driver"
        ).read_bytes() == b"driver-v1"
        checks["env_skip"] = updates_disabled(
            {UPDATE_ENV: "1"}
        ) and not updates_disabled({})

    passed = sum(1 for ok in checks.values() if ok)
    return {
        "stage": "updater_selftest",
        "ok": passed == len(checks),
        "checks": checks,
        "passed": passed,
        "total": len(checks),
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="xtrax-updater")
    sub = parser.add_subparsers(dest="command", required=True)

    p_self = sub.add_parser("selftest")
    p_self.set_defaults(action="selftest")

    p_verify = sub.add_parser("verify")
    p_verify.add_argument("manifest", type=Path)
    p_verify.add_argument("public_key")
    p_verify.set_defaults(action="verify")

    p_stage = sub.add_parser("stage")
    p_stage.add_argument("manifest", type=Path)
    p_stage.add_argument("public_key")
    p_stage.add_argument("payload_dir", type=Path)
    p_stage.add_argument("root", type=Path)
    p_stage.set_defaults(action="stage")

    p_roll = sub.add_parser("rollback")
    p_roll.add_argument("root", type=Path)
    p_roll.set_defaults(action="rollback")

    args = parser.parse_args(argv)
    if args.action == "selftest":
        payload = selftest()
    elif args.action == "verify":
        payload = load_verified_manifest(args.manifest, args.public_key)
    elif args.action == "stage":
        verified = load_verified_manifest(args.manifest, args.public_key)
        if not verified.get("ok"):
            payload = verified
        else:
            changes = changed_components(verified, args.root)
            payload = install_payloads(
                args.root,
                dict(verified, changed=changes.get("changes")),
                args.payload_dir,
            )
    else:
        payload = rollback(args.root)
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0 if payload.get("ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
