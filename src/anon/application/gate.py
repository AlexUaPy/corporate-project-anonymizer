"""Local export gate. Only the verified ZIP is intended for sharing."""
import hashlib
import json
import re
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from anon.application.edited import inventory
from anon.application.structure import check_layout
from anon.infrastructure.mapping_store import MAPPING_FILENAME, load_mapping

INDEX = "share_sha256_v1"
PRIVATE = {"private", ".git", ".ssh", MAPPING_FILENAME, "review.json", "changes.patch",
           ".npmrc", ".pypirc", ".netrc", "id_rsa", "id_ed25519"}
SECRET = re.compile(
    r"""(?ix)(?:-----BEGIN[ A-Z]*PRIVATE\ KEY-----|"""
    r"""(?:password|passwd|api[_-]?key|access[_-]?token|client[_-]?secret|secret|token)["']?\s*[:=]\s*["']?[^\s"',;}\]]+"""
    r"""|bearer\s+[a-z0-9._~-]{8,}|https?://[^/\s]+:[^/\s]+@)"""
)
EXECUTION = re.compile(r"\b(?:eval|exec|os\.system|subprocess\.\w+|child_process\.\w+|ProcessBuilder|Runtime\.getRuntime)\s*\(")
NETWORK = re.compile(r"https?://|\b(?:requests|httpx|urllib|socket|fetch|curl|wget)\b", re.I)
SENSITIVE = re.compile(r"\b(?:getenv|environ|process\.env|readFileSync|read_bytes)\b")
BUILD = {"package.json", "setup.py", "pyproject.toml", "pom.xml", "dockerfile",
         "build.gradle", "settings.gradle", "build.gradle.kts", "requirements.txt"}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def record(root, results, mapping, rules):
    mapping.metadata[INDEX] = {
        r.dest_path.relative_to(root).as_posix(): digest(r.dest_path.read_bytes())
        for r in results if not r.skipped
    }
    mapping.metadata["private_terms_v1"] = sorted(set(
        rules.company_names + rules.domains + rules.usernames))


def flags(name, raw, mapping):
    parts = name.casefold().split("/")
    if any(s in PRIVATE or s == ".env" or s.startswith(".env.") and s != ".env.example"
           or s.endswith((".pem", ".key", ".p12", ".pfx")) for s in parts):
        yield "private-path"
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError:
        yield "unverified-binary"
        return
    if "\0" in text or raw.startswith((b"PK\x03\x04", b"%PDF-")):
        yield "unverified-binary"
        return
    if (MAPPING_FILENAME in text or ('"entries"' in text and '"counters"' in text) or re.search(r'"(?:share_sha256_v1|private_terms_v1)"\s*:', text)):
        yield "private-mapping"
    values = name + "\n" + text
    folded = values.casefold()
    normalized = re.sub(r"[-_. ]", "", folded)
    for term in mapping.metadata.get("private_terms_v1", []):
        compact = re.sub(r"[-_. ]", "", term.casefold())
        if compact and (term.casefold() in folded or len(compact)>=5 and compact in normalized):
            yield "corporate-term"
            break
    if any(original and original.casefold() in folded for original in mapping.entries):
        yield "original-value"
    tokens = {e.anonymized for e in mapping.entries.values()}
    for hit in SECRET.finditer(values):
        # Only a complete mapped value can exempt an assignment.
        value = re.split(r"""[:=]\s*["']?""", hit.group(), maxsplit=1)
        if len(value)!=2 or value[1] not in tokens:
            yield "credential"
            break


def export_ai(bundle, dest):
    bundle, dest = Path(bundle).resolve(), Path(dest).resolve()
    if dest.exists() or dest.is_relative_to(bundle) or not dest.parent.is_dir():
        raise ValueError("Choose a new output directory outside the bundle")
    share = bundle/"share"
    private = bundle/"private"/MAPPING_FILENAME
    if share.resolve()!=share or private.resolve()!=private or not private.is_file():
        raise ValueError("Invalid bundle layout")
    mapping = load_mapping(bundle)
    expected = mapping.metadata.get(INDEX)
    if not isinstance(expected, dict) or not expected:
        raise ValueError("Missing export index. Anonymize the original with Phase 2I.")
    files = inventory(share)
    check_layout(Path(k) for k in files)
    issues = []
    def add(code, name=None, severity="block"):
        issues.append(dict(code=code, file=name, severity=severity))
    # Masking only the PEM header cannot establish that the body is safe.
    if any("PRIVATE KEY-----" in value.upper() for value in mapping.entries):
        add("private-key-source")
    if not any(t.strip() for t in mapping.metadata.get("private_terms_v1", [])):
        add("no-corporate-terms")
    for item in mapping.metadata.get("review_v1", []):
        code = item["code"]
        add(code, item["file"], "warning" if code in {"computed-import","computed-reference"} else "block")
    for name in sorted(expected.keys() ^ files.keys()):
        add("file-set-changed",name)
    with TemporaryDirectory(dir=dest.parent) as tmp:
        stage = Path(tmp)/"result"
        stage.mkdir()
        archive = Path(tmp)/"candidate.zip"
        with ZipFile(archive,"x") as out:
            for name in sorted(expected.keys() & files.keys()):
                raw = files[name].read_bytes()
                if digest(raw)!=expected[name]:
                    add("modified",name)
                    continue
                findings = list(flags(name,raw,mapping))
                for code in findings:
                    add(code,name)
                if not findings:
                    out.writestr(ZipInfo(name),raw,compress_type=ZIP_DEFLATED)
        blocked = any(i["severity"]=="block" for i in issues)
        report = dict(status="blocked" if blocked else "review" if issues else "ready",
                      files=len(files), issues=issues)
        if not blocked:
            with ZipFile(archive) as check:
                if check.namelist()!=sorted(expected) or any(
                        digest(check.read(k))!=v for k,v in expected.items()):
                    raise ValueError("ZIP verification failed")
            report["sha256"] = digest(archive.read_bytes())
            archive.rename(stage/"share.zip")
        (stage/"private-review.json").write_text(json.dumps(report,indent=2),encoding="utf8")
        if dest.exists():
            raise ValueError("Destination appeared")
        stage.rename(dest)
    return report


def review_edits(before, targets, changes):
    from collections import Counter
    result = []
    for name, action in changes.items():
        path = Path(name)
        codes = set()
        if path.name.lower() in BUILD or ".github/workflows/" in name.lower():
            codes.add("build-or-ci")
        if action=="removed":
            codes.add("deletion")
        else:
            previous = before[name].read_bytes().decode() if name in before else ""
            seen = Counter(previous.splitlines())
            for line in targets[name].decode().splitlines():
                if seen[line]:
                    seen[line] -= 1
                    continue
                for code,pattern in (("execution",EXECUTION),("network",NETWORK),
                                     ("sensitive-read",SENSITIVE),("credential",SECRET)):
                    if pattern.search(line):
                        codes.add(code)
        if codes:
            result.append({"file":name,"codes":sorted(codes)})
    return result

