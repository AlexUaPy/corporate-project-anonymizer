"""Static review of staged output. Never import or execute the input."""
import ast
import hashlib
import re

from anon.document_processors.content import scan_chunks


def literal(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a, b = literal(node.left), literal(node.right)
        if a is not None and b is not None:
            return a + b
    return None


def imports(tree):
    modules = {"importlib"}
    functions = {"__import__"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(a.asname or a.name for a in node.names if a.name == "importlib")
        if isinstance(node, ast.ImportFrom) and node.module == "importlib":
            functions.update(a.asname or a.name for a in node.names if a.name == "import_module")
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        f = call.func
        if ((isinstance(f, ast.Name) and f.id in functions) or
                (isinstance(f, ast.Attribute) and f.attr == "import_module"
                 and isinstance(f.value, ast.Name) and f.value.id in modules)):
            arg = call.args[0] if call.args else next(
                (k.value for k in call.keywords if k.arg == "name"), None)
            if arg is not None:
                yield arg


def python_imports(path, modules, warn, residual):
    raw = path.read_bytes()
    try:
        tree = ast.parse(raw.decode("utf-8-sig"))
    except SyntaxError:
        warn("unparsed-python", 0)
        return None
    offsets = []
    pos = 3 if raw.startswith(b"\xef\xbb\xbf") else 0
    for line in raw[pos:].replace(b"\r\n", b" \n").replace(b"\r", b"\n").split(b"\n"):
        offsets.append(pos)
        pos += len(line) + 1
    edits = []
    handled = set()
    for arg in imports(tree):
        handled.update(ast.walk(arg))
        name = literal(arg)
        if name is None:
            warn("computed-import", arg.lineno)
        elif name in modules and modules[name] != name:
            start = offsets[arg.lineno-1] + arg.col_offset
            end = offsets[arg.end_lineno-1] + arg.end_col_offset
            edits.append((start, end, repr(modules[name]).encode()))
        elif residual(name):
            warn("unresolved-import", arg.lineno)
    for node in ast.walk(tree):
        if node in handled or not isinstance(node, ast.BinOp):
            continue
        handled.update(ast.walk(node))
        value = literal(node)
        if value and residual(value):
            warn("composed-name", node.lineno)
    if not edits:
        return None
    parts, undo = [], []
    cursor = size = 0
    for start, end, token in sorted(edits):
        parts.extend((raw[cursor:start], token))
        size += start - cursor
        undo.append([size, token.decode(), raw[start:end].decode()])
        size += len(token)
        cursor = end
    raw = b"".join(parts + [raw[cursor:]])
    path.write_bytes(raw)
    return {"sha256": hashlib.sha256(raw).hexdigest(), "undo": undo}


class ImportRestorer:
    def __init__(self, base, record):
        self.base, self.record = base, record

    def restore(self, content, mapping):
        raw = content.encode()
        if hashlib.sha256(raw).hexdigest() != self.record["sha256"]:
            raise ValueError("Edited dynamic import file requires manual review")
        for pos, token, original in reversed(self.record["undo"]):
            if not raw.startswith(token.encode(), pos):
                raise ValueError("Invalid import index")
            raw = raw[:pos] + original.encode() + raw[pos + len(token.encode()):]
        return self.base.restore(raw.decode(), mapping)


def review(source, root, results, mapping, rules):
    files = [r for r in results if not r.skipped]
    modules, patches, risks = {}, {}, []
    for item in files:
        if item.dest_path.suffix.lower() == ".py":
            old = item.source_path.relative_to(source).with_suffix("").parts
            new = item.dest_path.relative_to(root).with_suffix("").parts
            if old[-1] == "__init__":
                old, new = old[:-1], new[:-1]
            if old and all(p.isidentifier() for p in old + new):
                modules[".".join(old)] = ".".join(new)
    needles = [re.sub(r"[-_. ]", "", n.casefold()) for n in rules.company_names]

    def residual(value):
        normalized = re.sub(r"[-_. ]", "", value.casefold())
        return any(len(n) >= 5 and n in normalized for n in needles)

    for item in files:
        path = item.dest_path
        rel = path.relative_to(root).as_posix()

        def warn(code, line):
            risks.append({"file": rel, "line": line, "code": code})

        if path.suffix.lower() == ".py":
            patch = python_imports(path, modules, warn, residual)
            if patch:
                patches[rel] = patch
        if residual(rel):
            warn("possible-name-in-path", 0)
        for chunk in scan_chunks(path):
            for number, line in enumerate(chunk.splitlines(), 1):
                if residual(line):
                    warn("possible-name", number)
                if path.suffix.lower() in {".js", ".mjs", ".cjs", ".java", ".scala"}:
                    if re.search(r"""\b(?:import|require|Class\.forName)\s*\(\s*(?!\s)(?:[^'"\s]|['"][^'"]*['"]\s*\+)""", line):
                        warn("computed-reference", number)
    if patches:
        mapping.metadata["python_imports_v1"] = patches
    if risks:
        mapping.metadata["review_v1"] = risks
    return risks

