"""
File system utilities: ignore rules, binary detection, path helpers.
"""

from __future__ import annotations

import fnmatch
from pathlib import Path

# Directories that are always completely ignored
IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".idea",
        ".vscode",
        "node_modules",
        "vendor",
        "dist",
        "build",
        "target",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        ".tox",
        "venv",
        ".venv",
        "env",
        ".env.d",
        "eggs",
        ".eggs",
    }
)

# Files that are always ignored
IGNORED_FILES: frozenset[str] = frozenset(
    {
        ".gitignore",
        ".gitattributes",
        ".gitmodules",
        ".DS_Store",
        "Thumbs.db",
        "desktop.ini",
    }
)

# Supported text/code extensions
TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".java",
        ".kt",
        ".kts",
        ".cs",
        ".js",
        ".ts",
        ".jsx",
        ".tsx",
        ".json",
        ".yaml",
        ".yml",
        ".xml",
        ".sql",
        ".md",
        ".txt",
        ".properties",
        ".env",
        ".cfg",
        ".conf",
        ".ini",
        ".toml",
        ".sh",
        ".bash",
        ".zsh",
        ".fish",
        ".ps1",
        ".bat",
        ".cmd",
        ".tf",
        ".tfvars",
        ".hcl",
        ".gradle",
        ".groovy",
        ".rb",
        ".go",
        ".rs",
        ".c",
        ".cpp",
        ".h",
        ".hpp",
        ".html",
        ".htm",
        ".css",
        ".scss",
        ".sass",
        ".less",
        ".vue",
        ".svelte",
        ".graphql",
        ".gql",
        ".proto",
        ".lock",
        ".log",
    }
)

# Special filenames treated as text (no extension)
TEXT_FILENAMES: frozenset[str] = frozenset(
    {
        "Dockerfile",
        "Jenkinsfile",
        "Makefile",
        "makefile",
        "GNUmakefile",
        "Vagrantfile",
        "Procfile",
        "Brewfile",
        ".env",
        ".envrc",
        "CHANGELOG",
        "README",
        "LICENSE",
        "NOTICE",
        "AUTHORS",
        "CONTRIBUTORS",
    }
)

# Document extensions that need specialized processing
DOCUMENT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".docx",
        ".xlsx",
        ".pdf",
    }
)


def is_ignored_dir(path: Path, extra_patterns: list[str] | None = None) -> bool:
    """Return True if this directory should be ignored."""
    name = path.name
    if name in IGNORED_DIRS:
        return True
    if extra_patterns:
        for pattern in extra_patterns:
            if fnmatch.fnmatch(name, pattern):
                return True
    return False


def is_ignored_file(path: Path, extra_patterns: list[str] | None = None) -> bool:
    """Return True if this file should be ignored."""
    name = path.name
    if name in IGNORED_FILES:
        return True
    if extra_patterns:
        for pattern in extra_patterns:
            if fnmatch.fnmatch(name, pattern):
                return True
    return False


def is_text_file(path: Path) -> bool:
    """Return True if this file should be processed as text/code."""
    if path.name in TEXT_FILENAMES:
        return True
    return path.suffix.lower() in TEXT_EXTENSIONS


def is_document_file(path: Path) -> bool:
    """Return True if this file requires document-specific processing."""
    return path.suffix.lower() in DOCUMENT_EXTENSIONS


def is_binary_file(path: Path, sample_size: int = 8192) -> bool:
    """
    Heuristic binary file detection.

    Reads the first sample_size bytes and checks for null bytes,
    which strongly indicate binary content.
    """
    try:
        with open(path, "rb") as f:
            chunk = f.read(sample_size)
        # Null bytes are a strong indicator of binary content
        if b"\x00" in chunk:
            return True
        # Try to decode as UTF-8
        import codecs
        codecs.getincrementaldecoder("utf-8")().decode(chunk, final=len(chunk) < sample_size)
        return False
    except UnicodeDecodeError:
        return True


def collect_files(
    root: Path,
    extra_ignore_patterns: list[str] | None = None,
) -> list[Path]:
    """
    Recursively collect all processable files under root.

    Respects ignore rules. Returns paths sorted for determinism.
    """
    result: list[Path] = []

    def _walk(directory: Path) -> None:
        entries = sorted(directory.iterdir())

        for entry in entries:
            if entry.is_symlink() or entry.resolve() != entry.absolute():
                continue
            if entry.is_dir():
                if not is_ignored_dir(entry, extra_ignore_patterns):
                    _walk(entry)
            elif entry.is_file():
                if not is_ignored_file(entry, extra_ignore_patterns):
                    result.append(entry)

    _walk(root)
    return result
