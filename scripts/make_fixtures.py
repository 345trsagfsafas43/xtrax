#!/usr/bin/env python3
"""Generate deterministic matrix fixture jars with JDK 21 tooling.

Outputs into ``corpus/matrix/generated/`` (or ``--output-dir``) and writes
``manifest.json`` in the same directory with factual expectations captured
from the generated jars. The signed fixture cannot be byte-deterministic
(RSA keys and signature timestamps vary), so its manifest entry has no
expected sha256; the generator records the actual digest in the report it
prints and in ``build-info.json``.

Fixtures produced:
  java8.jar, java11.jar, java17.jar, java21.jar
  module.jar          (module-info.class + one class)
  multi-release.jar   (base class + META-INF/versions/17 override)
  signed.jar          (keytool + jarsigner)
  nested.jar          (embedded jar, native entry, properties resource, class)
  malformed.jar       (one truncated .class entry)
  empty.jar           (zero entries)
  resources.jar       (only resources, no classes)

Usage:
  python scripts/make_fixtures.py [--output-dir PATH]
"""

from __future__ import annotations

import argparse
import io
import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "corpus" / "matrix" / "generated"
FIXED_DATE = (2020, 1, 1, 0, 0, 0)
JAR_SOURCES_MAIN = """\
public class Main {
    public static int answer() {
        return 42;
    }
}
"""


def _run(argv: list[str], cwd: Path | None = None) -> None:
    proc = subprocess.run(argv, cwd=str(cwd) if cwd else None, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(argv)}\n{proc.stdout}\n{proc.stderr}"
        )


def _java_available() -> bool:
    return all(shutil.which(tool) for tool in ("javac", "keytool", "jarsigner"))


def _read_tree(base: Path) -> dict[str, bytes]:
    entries: dict[str, bytes] = {}
    for path in sorted(base.rglob("*")):
        if path.is_file():
            entries[path.relative_to(base).as_posix()] = path.read_bytes()
    return entries


def _zip_bytes(entries: dict[str, bytes], manifest: str | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if manifest is not None:
            info = zipfile.ZipInfo("META-INF/MANIFEST.MF", date_time=FIXED_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, manifest)
        for name in sorted(entries):
            info = zipfile.ZipInfo(name, date_time=FIXED_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, entries[name])
    return buf.getvalue()


def _compile(
    work: Path,
    release: int,
    sources: dict[str, str],
) -> dict[str, bytes]:
    src_dir = work / f"src-{release}-{abs(hash(tuple(sorted(sources)))) % 100000}"
    classes_dir = work / f"classes-{release}-{abs(hash(tuple(sorted(sources)))) % 100000}"
    if src_dir.exists():
        shutil.rmtree(src_dir)
    if classes_dir.exists():
        shutil.rmtree(classes_dir)
    src_dir.mkdir(parents=True)
    classes_dir.mkdir(parents=True)
    paths: list[str] = []
    for rel, text in sorted(sources.items()):
        target = src_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        paths.append(str(target))
    _run(["javac", "--release", str(release), "-d", str(classes_dir), *paths], cwd=work)
    return _read_tree(classes_dir)


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _main_manifest() -> str:
    return "Manifest-Version: 1.0\r\nCreated-By: xtrax make_fixtures\r\n\r\n"


def _fixture(
    fid: str,
    filename: str,
    entries_count: int,
    major: int | None,
    expect_extra: list[dict] | None = None,
) -> dict:
    expect: list[dict] = [
        {"stage": "scan", "path": "stage", "equals": "fingerprint"},
        {"stage": "scan", "path": "archive.classes", "equals": entries_count},
    ]
    if major is not None:
        expect.append({"stage": "scan", "path": "class_version.newest_major", "equals": major})
    if expect_extra:
        expect.extend(expect_extra)
    return {
        "id": f"generated-{fid}",
        "path": f"corpus/matrix/generated/{filename}",
        "expect": expect,
    }


def generate(out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="xtrax-fixtures-"))
    fixtures: list[dict] = []
    try:
        # Release-specific simple jars.
        for release in (8, 11, 17, 21):
            classes = _compile(work, release, {"Main.java": JAR_SOURCES_MAIN})
            filename = f"java{release}.jar"
            _write(
                out_dir / filename,
                _zip_bytes(classes, manifest=_main_manifest()),
            )
            fixtures.append(_fixture(f"java{release}", filename, len(classes), 44 + release))

        # Modular jar.
        module_sources = {
            "module-info.java": "module fixture.mod { exports fixture.pkg; }\n",
            "fixture/pkg/Mod.java": (
                "package fixture.pkg;\n"
                'public class Mod { public static String id() { return "mod"; } }\n'
            ),
        }
        classes = _compile(work, 17, module_sources)
        _write(out_dir / "module.jar", _zip_bytes(classes, manifest=_main_manifest()))
        fixtures.append(
            _fixture(
                "module",
                "module.jar",
                len(classes),
                61,
                [
                    {"stage": "scan", "path": "archive.entries", "equals": 3},
                    {"stage": "scan", "path": "tags.0.id", "equals": "root-package-dump"},
                ],
            )
        )

        # Multi-release jar: base release-8 class, release-17 override, manifest flag.
        base = _compile(work, 8, {"mr/Main.java": "package mr; public class Main {}\n"})
        upper = _compile(
            work,
            17,
            {
                "mr/Main.java": (
                    "package mr; public class Main { public static int v() { return 17; } }\n"
                )
            },
        )
        mr_entries = {
            "mr/Main.class": base["mr/Main.class"],
            "META-INF/versions/17/mr/Main.class": upper["mr/Main.class"],
        }
        mr_manifest = (
            "Manifest-Version: 1.0\r\nMulti-Release: true\r\n"
            "Created-By: xtrax make_fixtures\r\n\r\n"
        )
        _write(out_dir / "multi-release.jar", _zip_bytes(mr_entries, manifest=mr_manifest))
        fixtures.append(
            _fixture(
                "multi-release",
                "multi-release.jar",
                1,
                52,
                [
                    {"stage": "scan", "path": "archive.multi_release_classes", "equals": 1},
                    {
                        "stage": "scan",
                        "path": "archive.manifest.Multi-Release",
                        "equals": "true",
                    },
                ],
            )
        )

        # Signed jar.
        signed_classes = _compile(work, 17, {"Signed.java": "public class Signed {}\n"})
        signed_path = out_dir / "signed.jar"
        _write(signed_path, _zip_bytes(signed_classes, manifest=_main_manifest()))
        keystore = work / "fixture.p12"
        if keystore.exists():
            keystore.unlink()
        _run(
            [
                "keytool",
                "-genkeypair",
                "-keystore",
                str(keystore),
                "-storetype",
                "PKCS12",
                "-storepass",
                "changeit",
                "-keypass",
                "changeit",
                "-alias",
                "fixture",
                "-keyalg",
                "RSA",
                "-keysize",
                "2048",
                "-validity",
                "3650",
                "-dname",
                "CN=xtrax fixture, O=fixture, C=US",
                "-noprompt",
            ]
        )
        _run(
            [
                "jarsigner",
                "-keystore",
                str(keystore),
                "-storepass",
                "changeit",
                "-keypass",
                "changeit",
                str(signed_path),
                "fixture",
            ]
        )
        fixtures.append(
            _fixture(
                "signed",
                "signed.jar",
                1,
                61,
                [
                    {"stage": "scan", "path": "archive.entries", "equals": 4},
                    {
                        "stage": "scan",
                        "path": "archive.manifest.SHA-384-Digest",
                        "exists": True,
                    },
                ],
            )
        )

        # Nested jar + native entry + resource + class.
        nested_inner = _zip_bytes(
            {"Inner.class": b"\xca\xfe\xba\xbe" + b"\x00" * 20},
            manifest=_main_manifest(),
        )
        nested_classes = _compile(work, 17, {"Outer.java": "public class Outer {}\n"})
        nested_entries = dict(nested_classes)
        nested_entries["lib/nested.jar"] = nested_inner
        nested_entries["natives/demo.dll"] = b"MZ" + b"\x00" * 62
        nested_entries["resources/app.properties"] = b"key=value\n"
        _write(out_dir / "nested.jar", _zip_bytes(nested_entries, manifest=_main_manifest()))
        fixtures.append(_fixture("nested", "nested.jar", 1, 61))

        # Malformed class entry (truncated after magic + version).
        malformed = {"bad/Bad.class": b"\xca\xfe\xba\xbe\x00\x00\x00\x34"}
        _write(out_dir / "malformed.jar", _zip_bytes(malformed, manifest=_main_manifest()))
        fixtures.append(
            _fixture(
                "malformed",
                "malformed.jar",
                0,
                None,
                [
                    {"stage": "scan", "path": "errors.0.entry", "equals": "bad/Bad.class"},
                    {"stage": "scan", "path": "errors.0.error", "contains": "truncated"},
                ],
            )
        )

        # Empty jar.
        _write(out_dir / "empty.jar", _zip_bytes({}))
        fixtures.append(_fixture("empty", "empty.jar", 0, None))

        # Resources-only jar.
        resources = {"resources/readme.txt": b"no classes here\n"}
        _write(out_dir / "resources.jar", _zip_bytes(resources, manifest=_main_manifest()))
        fixtures.append(_fixture("resources", "resources.jar", 0, None))

        manifest = {"version": 1, "fixtures": fixtures}
        (out_dir / "manifest.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )
        info: dict = {"generated": sorted(p.name for p in out_dir.glob("*.jar"))}
        import hashlib

        info["sha256"] = {
            p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(out_dir.glob("*.jar"))
        }
        (out_dir / "build-info.json").write_text(
            json.dumps(info, indent=2) + "\n", encoding="utf-8"
        )
        return manifest
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)
    if not _java_available():
        print(
            "make_fixtures: javac, keytool and jarsigner must be on PATH (JDK 21)",
            file=sys.stderr,
        )
        return 2
    manifest = generate(args.output_dir)
    print(
        f"generated {len(manifest['fixtures'])} fixtures in {args.output_dir} "
        f"with manifest {args.output_dir / 'manifest.json'}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
