"""Build a private review tree from a complete edited copy of share."""
import ast
import difflib
import json
import re
from collections import Counter

from pathlib import Path
from tempfile import TemporaryDirectory

from anon.anonymizers.text_anonymizer import TextRestorer
from anon.application.structure import check_layout, safe_part
from anon.infrastructure.mapping_store import load_mapping

TOKEN = re.compile(r"(?:company_|host_|user_|secret_|api_key_|jwt_token_|ssh_key_|db_|infra_|custom_|value_|PROJ-|TICKET-)[0-9]+")
PATH_TYPES = {"company_name", "domain", "username"}


def inventory(root):
    if not root.is_dir():
        raise ValueError("Missing input directory")
    files = {}
    for p in root.rglob("*"):
        if p.is_symlink() or p.resolve() != p or getattr(p, "is_junction", lambda: False)():
            raise ValueError("Linked input")
        if p.is_dir():
            continue
        if not p.is_file():
            raise ValueError("Unsupported input")
        rel = p.relative_to(root)
        for part in rel.parts:
            safe_part(part)
            if part.casefold() in {".git", ".anon_mapping.json"} or any(ord(c)<32 for c in part):
                raise ValueError("Reserved name")
        files[rel.as_posix()] = p
    return files


def decode(raw):
    if b"\x00" in raw:
        raise ValueError("Binary edits require manual review")
    return raw.decode("utf8")


def patch_for(name, old, new):
    def lines(raw):
        return [] if raw is None else [s + "\n" for s in decode(raw).split("\n")[:-1]] + (
            [decode(raw).split("\n")[-1]] if raw and not raw.endswith(b"\n") else [])
    a, b = "a/"+name, "b/"+name
    yield f"diff --git {a} {b}\n"
    if old is None:
        yield "new file mode 100644\n"
    if new is None:
        yield "deleted file mode 100644\n"
    for line in difflib.unified_diff(lines(old), lines(new),
                                     a if old is not None else "/dev/null",
                                     b if new is not None else "/dev/null"):
        yield line if line.endswith("\n") else line + "\n\\ No newline at end of file\n"


def restore_edited(bundle, edited, original, dest, *, allow_removals=False):
    from anon.application.service import AnonymizationService

    bundle, edited, original, dest = [Path(p).resolve() for p in (bundle, edited, original, dest)]
    roots = (bundle, edited, original, dest)
    if any(a.is_relative_to(b) for i,a in enumerate(roots) for j,b in enumerate(roots) if i != j):
        raise ValueError("Use four separate, non-overlapping paths")
    if dest.exists() or not dest.parent.is_dir():
        raise ValueError("Choose a new output under an existing directory")
    share = bundle/"share"
    base, incoming = inventory(share), inventory(edited)
    if not incoming:
        raise ValueError("Empty edited tree")
    missing = sorted(base.keys()-incoming.keys())
    if missing and not allow_removals:
        raise ValueError("Missing or moved files. Review the complete copy before --allow-removals")
    mapping = load_mapping(bundle)
    inverse = TextRestorer(mapping)
    tokens = {v.anonymized:v.category.value for v in mapping.entries.values()}
    known = {s for t in tokens for s in TOKEN.findall(t)}
    with TemporaryDirectory(dir=dest.parent) as tmp:
        root = Path(tmp)
        baseline = root/"baseline"
        result = AnonymizationService().restore_project(bundle, baseline)
        if result.failed_files or result.skipped_files:
            raise ValueError("Cannot verify original bundle")
        before = inventory(baseline)
        if len(before) != len(base):
            raise ValueError("Incomplete baseline")
        for name,p in before.items():
            src = original/name
            if src.resolve() != src or not src.is_file() or src.read_bytes()!=p.read_bytes():
                raise ValueError("Original diverged or bundle is not lossless")
        final = root/"output"
        tree = final/"tree"
        tree.mkdir(parents=True)
        targets, alerts = {}, []
        for name,path in incoming.items():
            rel = Path(name)
            raw = path.read_bytes()
            prior = base[name].read_bytes() if name in base else None
            if name not in base:
                alerts.append(name)
                for token,kind in tokens.items():
                    if token in name and kind not in PATH_TYPES:
                        raise ValueError("Non-identifier token in a new path")
                if set(TOKEN.findall(name))-known:
                    raise ValueError("Unknown path token")
            restored = Path(*(safe_part(inverse.restore(s,mapping)) for s in rel.parts))
            key = restored.as_posix()
            if restored.suffix != rel.suffix or any(s.casefold() in {".git",".anon_mapping.json"} for s in restored.parts):
                raise ValueError("Unsafe restored path")
            if key in targets or (name not in base and (original/restored).exists()):
                raise ValueError("Restored path collision")
            if name in base and key not in before:
                raise ValueError("Inconsistent baseline path")
            if raw == prior:
                value = before[key].read_bytes()
            else:
                text = decode(raw)
                old = decode(prior or b"")
                if set(TOKEN.findall(text))-known-set(TOKEN.findall(old)):
                    raise ValueError("Unknown token in edits")
                # A token can move to a new field without changing its count.
                added_lines = Counter(text.splitlines()) - Counter(old.splitlines())
                for token,kind in tokens.items():
                    if kind in {"secret", "api_key", "jwt", "ssh_key", "database", "url", "custom"}:
                        if any(token in line for line in added_lines):
                            raise ValueError("Sensitive placeholder in changed line")
                    if kind not in PATH_TYPES and text.count(token)>old.count(token):
                        raise ValueError("New use of a sensitive token")
                # Never replay old byte offsets against modified source. Literal
                # import targets are restored as literals, preserving edits.
                value = inverse.restore(text,mapping).encode()
                if restored.suffix.lower() == ".py":
                    ast.parse(value.decode("utf-8-sig"))
                if restored.suffix.lower() == ".json":
                    json.loads(value.decode("utf-8-sig"))
            targets[key] = value
        check_layout(Path(k) for k in targets)
        for key,value in targets.items():
            target = tree/key
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(value)
        changes = {}
        with (final/"changes.patch").open("w",encoding="utf8",newline="") as out:
            for name in sorted(before.keys() | targets.keys()):
                a = before[name].read_bytes() if name in before else None
                b = targets.get(name)
                if a != b:
                    changes[name] = "added" if a is None else "removed" if b is None else "modified"
                    out.writelines(patch_for(name,a,b))
        from anon.application.gate import review_edits
        summary = {"risks":review_edits(before,targets,changes),"changes":changes,"missing_from_share":missing,"new_paths":alerts}
        (final/"review.json").write_text(json.dumps(summary,indent=2),encoding="utf8")
        if dest.exists():
            raise ValueError("Destination appeared during restore")
        final.rename(dest)
        return summary

