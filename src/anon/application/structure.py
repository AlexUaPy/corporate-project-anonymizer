"""Project layout and checks on the staged, unpublished tree."""
import ast
import json
import ntpath
from pathlib import Path, PureWindowsPath
from xml.etree import ElementTree
from zipfile import ZipFile

from anon.anonymizers.text_anonymizer import TextAnonymizer, spans
from anon.document_processors.content import scan_chunks

KEY = "renamed_paths_v1"


def check_layout(paths):
    files, dirs = set(), {}
    for path in paths:
        key = path.as_posix().casefold()
        if key in files or key in dirs:
            raise ValueError("Conflicting output file names")
        files.add(key)
        for folder in path.parents:
            name = folder.as_posix().casefold()
            if name in files or dirs.setdefault(name, folder.as_posix()) != folder.as_posix():
                raise ValueError("Conflicting output directories")


def reserved(value: str) -> bool:
    if hasattr(ntpath, "isreserved"):
        return ntpath.isreserved(value)
    return PureWindowsPath(value).is_reserved()


def safe_part(value):
    if (not value or value in {".", ".."} or value.endswith((" ", "."))
            or any(c in value for c in '/\\:*?"<>|\0') or reserved(value)):
        raise ValueError("Unsafe path component")
    return value


def plan_paths(root, files, detector, plan, counts, changed):
    parts = {}
    for file in sorted(files):
        rel = file.relative_to(root)
        for part in (*rel.parts[:-1], rel.stem):
            if part not in parts:
                hits = spans(part, detector.detect(part, file))
                parts[part] = hits
                plan.observe(part, hits)
            if parts[part]:
                changed.add(file)
                counts["path"] += len(parts[part])
        plan.observe(rel.name, [])
    return parts


def output_paths(root, files, parts, mapping):
    engine = TextAnonymizer(mapping)
    names = {p: safe_part(engine.anonymize(p, hits, mapping)[0]) if hits else p
             for p, hits in parts.items()}
    result, renamed, actual = {}, [], []
    for file in files:
        rel = file.relative_to(root)
        target = Path(*(names[p] for p in rel.parts[:-1]), names[rel.stem] + rel.suffix)
        result[file] = target
        published = target.with_suffix(".anonymized.txt") if rel.suffix.lower() == ".pdf" else target
        actual.append(published)
        if target != rel:
            renamed.append(published.as_posix())
    check_layout(actual)
    if renamed:
        mapping.metadata[KEY] = sorted(renamed)
    return result


def restore_paths(root, dest, files, mapping, restorer):
    # The private list selects existing files only. Never use a mapping path as a destination.
    marked = mapping.metadata.get(KEY, [])
    if not isinstance(marked, list) or not all(isinstance(s, str) for s in marked):
        raise ValueError("Invalid path index")
    pending = set(marked)
    result = {}
    for file in files:
        rel = file.relative_to(root)
        if rel.as_posix() in pending:
            pending.remove(rel.as_posix())
            restored = [safe_part(restorer.restore(p, mapping)) for p in rel.parts]
            rel = Path(*restored)
            if rel.suffix != file.suffix:
                raise ValueError("Unexpected extension change")
        target = dest / rel
        if (target.resolve() != target or target.exists() or target.is_symlink()
                or any(parent.is_file() for parent in target.parents)):
            raise ValueError("Unsafe or occupied restore destination")
        result[file] = rel
    if pending:
        raise ValueError("Missing renamed files")
    check_layout(result.values())
    return result


def metadata_text(path):
    if path.suffix.lower() in {".xlsx", ".docx"}:
        with ZipFile(path) as archive:
            for name in archive.namelist():
                if name.startswith("docProps/") and name.endswith(".xml"):
                    for node in ElementTree.fromstring(archive.read(name)).iter():
                        if node.text:
                            yield node.text
                        yield from node.attrib.values()


def verify(root, results, detector):
    for item in results:
        if item.skipped:
            continue
        path = item.dest_path
        rel = path.relative_to(root)
        def check(text):
            if detector.detect(text, path):
                raise ValueError("Corporate rule still matches staged output")
        for part in (*rel.parts[:-1], rel.stem):
            check(part)
        for chunk in scan_chunks(path):
            check(chunk)
        for value in metadata_text(path):
            check(value)
        parser = {".py": ast.parse, ".json": json.loads}.get(path.suffix.lower())
        if parser:
            try:
                parser(item.source_path.read_text(encoding="utf-8-sig"))
            except (SyntaxError, ValueError):
                continue
            try:
                parser(path.read_text(encoding="utf-8-sig"))
            except (SyntaxError, ValueError):
                raise ValueError("Invalid syntax after anonymization") from None

