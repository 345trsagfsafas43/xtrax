"""Stage 2b: normalize illegal JVM identifiers to legal Java identifiers.

Obfuscators such as ZKM emit legal JVM names that are illegal Java source
names: package segment ``911``, class ``911$0151``.  Those are legal binary
names but javac can never accept them in source, so every verify run counts
them as name-invalid and nothing downstream is judgeable.

This stage rewrites a decompiled source tree into a new tree where every
package segment, class name and remaining illegal identifier token is a legal
Java identifier, deterministically:

- package segment ``911`` -> ``pkg_911``
- class simple name ``911$0151`` -> ``C911$0151`` (``$`` is legal, kept)
- keyword name -> ``Cls_`` / ``pkg_`` prefixed, collisions suffixed ``_2``...

The map is derived from the sorted set of names found in the tree (file
paths, package declarations, class declarations), so reruns and different
trees from the same jar produce the same map.  Output is cached under its
own stage name with params ``{"map_version": ...}`` plus a fingerprint of
the input tree.

Bare references rely on name maps, not scope resolution: any identifier
token equal to a known class/package/generic-illegal name is rewritten the
same way at every site, which preserves semantics because declarations and
uses change together.  Strings, char literals, comments and numeric
literals are never touched.  One special case: Vineflower renames illegal
constructors to ``_11$0000/* $VF was: 911$0000 */``; when the ``was`` name
is a class declared in the same file and the token precedes ``(``, it is
rewritten to the mapped constructor name.
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any, Optional

from . import verify as verify_stage
from .cache import StageCache
from .util import read_json, relpath, reset_dir, sha256_file, write_json

MAP_VERSION = "1"
REVISION = "2"

KEYWORDS = verify_stage.JAVA_KEYWORDS
IDENT_RE = verify_stage.IDENT_RE

TOKEN_RE = re.compile(
    r"""
    (?P<ws>\s+)
  | (?P<lcomment>//[^\n]*)
  | (?P<bcomment>/\*.*?\*/)
  | (?P<textblock>\"\"\"(?:.|\n)*?\"\"\")
  | (?P<str>\"(?:\\.|[^"\\])*\")
  | (?P<chr>'(?:\\.|[^'\\])*')
  | (?P<number>(
        (?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|[0-9][0-9_]*(?:[eE][+-]?[0-9_]+)?)
        [fFdDlL]?(?![A-Za-z0-9_$])
    ))
  | (?P<word>[0-9][A-Za-z0-9_$]*)
  | (?P<id>[A-Za-z_$][A-Za-z0-9_$]*)
  | (?P<punct>::|.)
""",
    re.S | re.X,
)

# A digit-leading token that is not a number is an illegal identifier
# (class/package/member name).  Pure digit runs lex as numbers and only count
# as names where a name is expected (package/import/declaration) or inside a
# dotted chain that contains a real identifier, never as an expression literal.
NAME_KINDS = ("id", "word")


def is_name(kind: str, text: str) -> bool:
    if kind in NAME_KINDS:
        return True
    return kind == "number" and text.isdigit()


DECL_KEYWORDS = frozenset(("class", "interface", "enum", "record"))
VF_RE = re.compile(r"\$VF was:\s*([^\s*]+)")
VF_CTOR_RE = re.compile(r"^_[0-9]+\$")
LOADED_FROM_RE = re.compile(r"JADX INFO: loaded from:\s*.+:([^\s:]+)\.class")


def lex(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    pos = 0
    while pos < len(text):
        m = TOKEN_RE.match(text, pos)
        if not m:  # pragma: no cover - punct '.' consumes anything left
            out.append(("punct", text[pos]))
            pos += 1
            continue
        out.append((m.lastgroup, m.group()))
        pos = m.end()
    return out


def _sig(tokens: list[tuple[str, str]]) -> list[tuple[int, str, str]]:
    """Significant (non-whitespace, non-comment) tokens with own indices."""
    return [
        (i, kind, text)
        for i, (kind, text) in enumerate(tokens)
        if kind not in ("ws", "lcomment", "bcomment")
    ]


def sanitize_package(seg: str) -> str:
    if IDENT_RE.match(seg) and seg not in KEYWORDS:
        return seg
    cleaned = re.sub(r"[^A-Za-z0-9_$]", "_", seg) or "_"
    if cleaned[0].isdigit() or cleaned in KEYWORDS or not IDENT_RE.match(cleaned):
        cleaned = "pkg_" + cleaned
    return cleaned


def sanitize_class(name: str) -> str:
    if IDENT_RE.match(name) and name not in KEYWORDS:
        return name
    cleaned = re.sub(r"[^A-Za-z0-9_$]", "_", name) or "_"
    if cleaned[0].isdigit():
        cleaned = "C" + cleaned
    if cleaned in KEYWORDS or not IDENT_RE.match(cleaned):
        cleaned = "Cls_" + cleaned
    return cleaned


def _dedupe(
    names: set[str],
    sanitizer,
    reserved: Optional[set[str]] = None,
    aliases: Optional[dict[str, str]] = None,
) -> dict[str, str]:
    """Deterministic map; legal names always keep their own spelling.

    ``reserved`` blocks illegal names from sanitizing onto a legal name owned
    by another namespace (class or package). ``aliases`` pins names that an
    engine already emitted as legal-but-engine-specific spelling (jadx's
    ``p000911`` package) onto the canonical spelling; alias targets may
    repeat for package segments (``p000911.p001911`` -> ``pkg_911.pkg_911``).
    """
    used: set[str] = set(reserved or ())
    out: dict[str, str] = {}
    alias_map = aliases or {}
    for orig in sorted(alias_map):
        target = alias_map[orig]
        out[orig] = target
        used.add(target)
    ordered = sorted(names)
    ordered.sort(
        key=lambda n: 0 if sanitizer(n) == n else 1  # stable
    )
    for orig in ordered:
        if orig in alias_map:
            continue
        cand = sanitizer(orig)
        if cand == orig:
            used.add(cand)
            out[orig] = cand
            continue
        base = cand
        n = 2
        while cand in used:
            cand = f"{base}_{n}"
            n += 1
        used.add(cand)
        out[orig] = cand
    return dict(sorted(out.items()))


def _decl_package(sig: list[tuple[int, str, str]]) -> Optional[list[str]]:
    for i, (_idx, kind, text) in enumerate(sig):
        if kind == "id" and text == "package":
            segs: list[str] = []
            for _j, kind2, text2 in sig[i + 1 :]:
                if text2 == ";":
                    break
                if is_name(kind2, text2):
                    segs.append(text2)
            return segs or None
    return None


def _decl_names(sig: list[tuple[int, str, str]]) -> list[str]:
    names: list[str] = []
    for i in range(1, len(sig)):
        _idx, kind, text = sig[i]
        prev_text = sig[i - 1][2]
        prev_kind = sig[i - 1][1]
        prevprev = sig[i - 2][2] if i >= 2 else ""
        if (
            is_name(kind, text)
            and prev_kind == "id"
            and prev_text in DECL_KEYWORDS
            and prevprev != "."
        ):
            names.append(text)
    return names


class _FileInfo:
    __slots__ = (
        "path",
        "rel_parts",
        "stem",
        "path_pkg",
        "decl_pkg",
        "decl_names",
        "text",
    )

    def __init__(self, path: Path, rel_parts: list[str], text: str) -> None:
        self.path = path
        self.text = text
        self.rel_parts = rel_parts
        stem = rel_parts[-1]
        self.stem = stem[: -len(".java")] if stem.endswith(".java") else stem
        self.path_pkg = rel_parts[:-1]
        sig = _sig(lex(text))
        self.decl_pkg = _decl_package(sig)
        self.decl_names = _decl_names(sig)

    @property
    def effective_pkg(self) -> list[str]:
        return self.decl_pkg if self.decl_pkg is not None else self.path_pkg


def _collect(src_dir: Path) -> list[_FileInfo]:
    infos: list[_FileInfo] = []
    for path in sorted(p for p in src_dir.rglob("*.java") if p.is_file()):
        rel = path.relative_to(src_dir)
        parts = list(rel.parts)
        if parts and parts[0] == "sources":
            parts = parts[1:]
        if not parts:
            continue
        text = path.read_bytes().decode("utf-8", "surrogateescape")
        infos.append(_FileInfo(path, parts, text))
    return infos


def build_maps(
    infos: list[_FileInfo],
    aliases: Optional[dict[str, dict[str, str]]] = None,
) -> tuple[dict[str, str], dict[str, str], dict[str, str], set[str]]:
    aliases = aliases or {}
    pkg_aliases = aliases.get("packages") or {}
    class_aliases = aliases.get("classes") or {}
    pkg_names: set[str] = set()
    class_names: set[str] = set()
    pkg_paths: set[str] = set()
    for info in infos:
        for seg in info.effective_pkg + info.path_pkg:
            pkg_names.add(seg)
        for k in range(1, len(info.effective_pkg) + 1):
            pkg_paths.add(".".join(info.effective_pkg[:k]))
        for k in range(1, len(info.path_pkg) + 1):
            pkg_paths.add(".".join(info.path_pkg[:k]))
        class_names.add(info.stem)
        class_names.update(info.decl_names)

    pkg_map = _dedupe(pkg_names, sanitize_package, aliases=pkg_aliases)
    class_map = _dedupe(class_names, sanitize_class, aliases=class_aliases)

    generic_names: set[str] = set()
    for info in infos:
        for kind, text in lex(info.text):
            if kind == "word" and text not in class_map:
                generic_names.add(text)
    generic_map = _dedupe(
        generic_names,
        sanitize_class,
        reserved=set(class_map.values()) | set(pkg_map.values()),
    )
    return pkg_map, class_map, generic_map, pkg_paths


def _rewrite_file(
    info: _FileInfo,
    pkg_map: dict[str, str],
    class_map: dict[str, str],
    generic_map: dict[str, str],
    pkg_paths: set[str],
) -> tuple[str, int, int]:
    """Return (new_text, replacements, vf_ctors_fixed)."""
    tokens = lex(info.text)
    sig = _sig(tokens)
    repl: dict[int, str] = {}
    vf_fixed = 0
    decl_set = set(info.decl_names) | {info.stem}

    def class_repl(text: str) -> Optional[str]:
        if text in class_map:
            return class_map[text]
        if text in generic_map:
            return generic_map[text]
        return None

    def pkg_repl(text: str) -> str:
        return pkg_map.get(text) or sanitize_package(text)

    i = 0
    n = len(sig)
    while i < n:
        idx, kind, text = sig[i]
        prev_text = sig[i - 1][2] if i else ""

        # package declaration: every segment is a package segment
        if kind == "id" and text == "package":
            j = i + 1
            while j < n and sig[j][2] != ";":
                if is_name(sig[j][1], sig[j][2]):
                    repl[sig[j][0]] = pkg_repl(sig[j][2])
                j += 1
            i = j + 1
            continue

        # import: package prefix, then class chain (last segment is a member
        # for static imports; wildcard imports end in a package path)
        if kind == "id" and text == "import":
            j = i + 1
            static = j < n and sig[j][2] == "static"
            if static:
                j += 1
            seg_pos: list[int] = []
            while j < n and sig[j][2] != ";":
                if is_name(sig[j][1], sig[j][2]):
                    seg_pos.append(j)
                j += 1
            seg_texts = [sig[sp][2] for sp in seg_pos]
            wildcard = j > 0 and sig[j - 1][2] == "*"
            if seg_texts:
                if static:
                    class_end = len(seg_texts) - 1
                    pkg_len = 0
                    for k in range(max(0, class_end - 1), 0, -1):
                        if ".".join(seg_texts[:k]) in pkg_paths:
                            pkg_len = k
                            break
                    if pkg_len == 0 and class_end > 1:
                        pkg_len = class_end - 1
                    for k, spos in enumerate(seg_pos):
                        _sidx, ckind, stext = sig[spos]
                        if k < pkg_len:
                            repl[_sidx] = pkg_repl(stext)
                        elif k == len(seg_texts) - 1:
                            if stext in class_map:
                                repl[_sidx] = class_map[stext]
                            elif stext in generic_map:
                                repl[_sidx] = generic_map[stext]
                            elif ckind == "word":
                                repl[_sidx] = sanitize_class(stext)
                        else:
                            mapped = class_repl(stext)
                            if mapped is not None:
                                repl[_sidx] = mapped
                            elif ckind == "word":
                                repl[_sidx] = generic_map.get(stext) or sanitize_class(stext)
                            else:
                                repl[_sidx] = class_map.get(stext) or sanitize_class(stext)
                else:
                    pkg_len = 0
                    if wildcard:
                        pkg_len = len(seg_texts)
                    else:
                        for k in range(len(seg_texts) - 1, 0, -1):
                            if ".".join(seg_texts[:k]) in pkg_paths:
                                pkg_len = k
                                break
                        if pkg_len == 0 and len(seg_texts) > 1:
                            pkg_len = len(seg_texts) - 1
                    for k, spos in enumerate(seg_pos):
                        sidx, ckind, stext = sig[spos]
                        if k < pkg_len:
                            repl[sidx] = pkg_repl(stext)
                        else:
                            mapped = class_repl(stext)
                            if mapped is not None:
                                repl[sidx] = mapped
                            elif ckind == "word":
                                repl[sidx] = generic_map.get(stext) or sanitize_class(stext)
                            else:
                                repl[sidx] = class_map.get(stext) or sanitize_class(stext)
            i = j + 1
            continue

        # class/interface/enum/record declaration name
        if (
            kind == "id"
            and text in DECL_KEYWORDS
            and prev_text != "."
            and i + 1 < n
            and is_name(sig[i + 1][1], sig[i + 1][2])
        ):
            nidx, _nkind, ntext = sig[i + 1]
            repl[nidx] = class_map.get(ntext) or sanitize_class(ntext)
            i += 2
            continue

        if not is_name(kind, text):
            i += 1
            continue

        # continuation of a qualified chain: handled from its head
        if prev_text in (".", "::"):
            mapped = class_repl(text)
            if mapped and mapped != text:
                repl[idx] = mapped
            elif kind == "word":
                repl[idx] = generic_map.get(text) or sanitize_class(text)
            i += 1
            continue

        # Vineflower-renamed illegal method/constructor name:
        # `_11$9fce/* $VF was: 911$9fce */(` or `_11$0000/* $VF was: 911$0000 */(`.
        # References keep the original illegal name, so both the declaration
        # and its uses must map to the same canonical name.
        if kind == "id" and VF_CTOR_RE.match(text):
            for nxt in range(idx + 1, min(idx + 4, len(tokens))):
                tkind, ttext = tokens[nxt]
                if tkind == "bcomment":
                    m = VF_RE.search(ttext)
                    if m:
                        # next significant token must be '('
                        k = nxt + 1
                        while k < len(tokens) and tokens[k][0] == "ws":
                            k += 1
                        if k < len(tokens) and tokens[k][1] == "(":
                            was = m.group(1)
                            target = class_map.get(was) or generic_map.get(was)
                            if target is None and was in decl_set:
                                target = sanitize_class(was)
                            if target is not None:
                                repl[idx] = target
                                vf_fixed += 1
                    break
                if tkind != "ws":
                    break
            if idx in repl:
                i += 1
                continue

        # head of a qualified chain or a bare name
        chain: list[int] = [i]
        j = i
        while j + 2 < n and sig[j + 1][2] == "." and is_name(sig[j + 2][1], sig[j + 2][2]):
            j += 2
            chain.append(j)
        segment_texts = [sig[c][2] for c in chain]

        # A chain of pure numbers (`1.5`, numeric literals) is not a name.
        if all(sig[c][1] == "number" for c in chain):
            i = chain[-1] + 1
            continue

        # A package prefix is only claimed when that exact prefix exists in
        # the tree's package paths. Mapping a head such as `this` or an
        # object variable as a package segment would rename keywords and
        # member accesses into bogus class names.
        pkg_len = 0
        for k in range(len(chain), 0, -1):
            if ".".join(segment_texts[:k]) in pkg_paths:
                pkg_len = k
                break

        for pos, cpos in enumerate(chain):
            cidx, ckind, ctext = sig[cpos]
            if pos < pkg_len:
                repl[cidx] = pkg_repl(ctext)
            else:
                mapped = class_repl(ctext)
                if mapped is not None:
                    if mapped != ctext:
                        repl[cidx] = mapped
                elif ckind == "word":
                    repl[cidx] = generic_map.get(ctext) or sanitize_class(ctext)
        i = chain[-1] + 1

    out: list[str] = []
    changed = 0
    for ti, (_kind, ttext) in enumerate(tokens):
        new = repl.get(ti, ttext)
        if new != ttext:
            changed += 1
        out.append(new)
    return "".join(out), changed, vf_fixed


def normalize_tree(
    src_dir: Path,
    dest_dir: Path,
    aliases: Optional[dict[str, dict[str, str]]] = None,
) -> dict[str, Any]:
    """Rewrite src_dir into dest_dir with legal identifiers. Returns the
    summary dict (also carries the full maps under ``maps`` for caching)."""
    started = time.monotonic()
    src_dir = Path(src_dir).resolve()
    dest_dir = Path(dest_dir).resolve()
    if dest_dir == src_dir or src_dir in dest_dir.parents or dest_dir in src_dir.parents:
        raise ValueError(f"normalize dest overlaps source: {src_dir} -> {dest_dir}")
    if not src_dir.is_dir():
        raise ValueError(f"source dir not found: {src_dir}")

    reset_dir(dest_dir)
    infos = _collect(src_dir)
    pkg_map, class_map, generic_map, pkg_paths = build_maps(infos, aliases)

    renamed_files = 0
    tokens_rewritten = 0
    vf_fixed = 0
    class_keys: dict[str, str] = {}
    for info in infos:
        new_text, count, vf = _rewrite_file(info, pkg_map, class_map, generic_map, pkg_paths)
        tokens_rewritten += count
        vf_fixed += vf
        new_pkg = [pkg_map.get(s) or sanitize_package(s) for s in info.effective_pkg]
        new_stem = class_map.get(info.stem) or sanitize_class(info.stem)
        dest = (
            dest_dir.joinpath(*new_pkg, new_stem + ".java")
            if new_pkg
            else dest_dir / (new_stem + ".java")
        )
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(new_text.encode("utf-8", "surrogateescape"))
        old_rel = "/".join(info.path_pkg + [info.stem])
        new_rel = "/".join(new_pkg + [new_stem])
        class_keys[old_rel] = new_rel
        if old_rel != new_rel:
            renamed_files += 1

    result: dict[str, Any] = {
        "stage": "normalize",
        "map_version": MAP_VERSION,
        "revision": REVISION,
        "src_dir": str(src_dir),
        "dir": str(dest_dir),
        "files": len(infos),
        "renamed_files": renamed_files,
        "aliases": aliases or {},
        "package_segments": len(pkg_map),
        "renamed_package_segments": sum(1 for k, v in pkg_map.items() if k != v),
        "class_names": len(class_map),
        "renamed_class_names": sum(1 for k, v in class_map.items() if k != v),
        "generic_names": len(generic_map),
        "tokens_rewritten": tokens_rewritten,
        "vf_constructors_fixed": vf_fixed,
        "seconds": round(time.monotonic() - started, 3),
        "maps": {
            "packages": pkg_map,
            "classes": class_map,
            "generic": generic_map,
            "class_keys": dict(sorted(class_keys.items())),
        },
    }
    return result


def _tree_fingerprint(src_dir: Path) -> str:
    from .util import sha256_json

    items = []
    for path in sorted(p for p in src_dir.rglob("*.java") if p.is_file()):
        items.append([relpath(path, src_dir), path.stat().st_size, sha256_file(path)])
    return sha256_json(items)


def normalize_cached(
    cache: StageCache,
    tag: str,
    src_dir: Path,
    tool_ids: dict[str, str],
    use_cache: bool = True,
    aliases: Optional[dict[str, dict[str, str]]] = None,
    generation: Optional[str] = None,
) -> dict[str, Any]:
    """Normalize src_dir under cache stage ``normalize-<tag>``.

    ``generation`` (audit XT-09): when given, writes go to a private
    staging slot and are published to the live slot only on completion,
    so a deadline-abandoned daemon worker cannot corrupt the live tree.
    The returned result carries ``_published`` (False while staged).
    """
    started = time.monotonic()
    src_dir = Path(src_dir).resolve()
    stage = "normalize-" + tag
    aliases = aliases or {}
    params = {
        "map_version": MAP_VERSION,
        "revision": REVISION,
        "source": tag,
        "src_dir": str(src_dir),
        "aliases": aliases,
        "src_fingerprint": _tree_fingerprint(src_dir) if src_dir.is_dir() else "missing",
    }
    key = cache.key(stage, params, tool_ids)
    slot = cache.open(stage, key)
    if (
        use_cache
        and slot.hit
        and (slot.directory / "src").is_dir()
        and (slot.directory / "map.json").is_file()
    ):
        cached = read_json(slot.directory / "result.json", default=None)
        if (
            isinstance(cached, dict)
            and cached.get("map_version") == MAP_VERSION
            and cached.get("revision") == REVISION
            and (slot.directory / "map.json").is_file()
        ):
            cached = dict(cached)
            cached["cached"] = True
            cached["seconds"] = round(time.monotonic() - started, 3)
            return cached

    dest = slot.directory / "src"
    if generation:
        staged = cache.staging(slot, generation)
        cache.begin(staged)
        dest = staged.directory / "src"
        result = normalize_tree(src_dir, dest, aliases=aliases)
        maps = result.pop("maps")
        result["cached"] = False
        result["map"] = str(staged.directory / "map.json")
        write_json(
            staged.directory / "map.json",
            {"map_version": MAP_VERSION, "revision": REVISION, **maps},
        )
        write_json(staged.directory / "result.json", result)
        cache.commit(staged, {"source": tag, "files": result["files"]})
        # Publish now: this call completed synchronously, so the live slot
        # can take the staged tree atomically.
        cache.publish(staged, slot)
        result["map"] = str(slot.directory / "map.json")
        result["dir"] = str(slot.directory / "src")
        result["_published"] = True
        result["_staged_slot"] = None
        return result
    cache.begin(slot)
    result = normalize_tree(src_dir, dest, aliases=aliases)
    maps = result.pop("maps")
    result["cached"] = False
    result["map"] = str(slot.directory / "map.json")
    write_json(
        slot.directory / "map.json",
        {"map_version": MAP_VERSION, "revision": REVISION, **maps},
    )
    write_json(slot.directory / "result.json", result)
    cache.commit(slot, {"source": tag, "files": result["files"]})
    return result


def derive_aliases(src_dir: Path, jar_keys: set[str]) -> dict[str, dict[str, str]]:
    """Engine-specific legal spellings -> canonical spellings from jar keys.

    jadx renames illegal package segments ``911`` to ``p000911`` / ``p001911``
    and some classes to ``AnonymousClass911`` while recording the original
    class key in a ``loaded from`` comment. Canonical normalization derives
    names from jar keys (``pkg_911``, ``C911``); aliasing jadx's spelling onto
    those keeps its normalized tree compatible with the other engines so the
    per-class merge produces one consistent package layout.
    """
    src_dir = Path(src_dir)
    if not src_dir.is_dir() or not jar_keys:
        return {}
    pkg_alias: dict[str, str] = {}
    cls_alias: dict[str, str] = {}
    pkg_ambiguous: set[str] = set()
    cls_ambiguous: set[str] = set()

    def add_alias(
        target: dict[str, str],
        ambiguous: set[str],
        raw: str,
        canon: str,
    ) -> None:
        if not raw or raw == canon or raw in ambiguous:
            return
        existing = target.get(raw)
        if existing is not None and existing != canon:
            ambiguous.add(raw)
            target.pop(raw, None)
            return
        target[raw] = canon

    for path in sorted(p for p in src_dir.rglob("*.java") if p.is_file()):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        match = LOADED_FROM_RE.search(text[:16384])
        if not match:
            continue
        key = match.group(1)
        if key not in jar_keys:
            continue
        orig = key.split("/")
        orig_pkg, orig_cls = orig[:-1], orig[-1]
        rel_parts = list(path.relative_to(src_dir).parts)
        if rel_parts and rel_parts[0] == "sources":
            rel_parts = rel_parts[1:]
        if not rel_parts:
            continue
        path_pkg = rel_parts[:-1]
        raw_stem = rel_parts[-1][: -len(".java")]
        sig = _sig(lex(text))
        decl_pkg = _decl_package(sig)
        raw_pkg = decl_pkg if decl_pkg is not None else path_pkg
        if len(raw_pkg) == len(orig_pkg):
            for raw_seg, orig_seg in zip(raw_pkg, orig_pkg, strict=True):
                add_alias(
                    pkg_alias,
                    pkg_ambiguous,
                    raw_seg,
                    sanitize_package(orig_seg),
                )
        add_alias(
            cls_alias,
            cls_ambiguous,
            raw_stem,
            sanitize_class(orig_cls),
        )

    out: dict[str, dict[str, str]] = {}
    if pkg_alias:
        out["packages"] = dict(sorted(pkg_alias.items()))
    if cls_alias:
        out["classes"] = dict(sorted(cls_alias.items()))
    return out
