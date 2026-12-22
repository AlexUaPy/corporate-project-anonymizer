"""
Entropy-based detector for high-entropy secrets and tokens.

Uses Shannon entropy analysis to find random-looking strings
that likely represent API keys, passwords, or other secrets.
"""

from __future__ import annotations

from pathlib import Path

from anon.domain.models import DetectionMatch, SensitivityCategory
from anon.utils.entropy import find_high_entropy_strings
from anon.utils.logging import get_logger

logger = get_logger(__name__)

# File types where entropy detection is most useful
_ENTROPY_RELEVANT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".env",
        ".properties",
        ".yaml",
        ".yml",
        ".json",
        ".xml",
        ".conf",
        ".cfg",
        ".ini",
        ".toml",
        ".sh",
        ".bash",
    }
)

_ENTROPY_RELEVANT_NAMES: frozenset[str] = frozenset(
    {
        ".env",
        "Dockerfile",
        "Jenkinsfile",
    }
)


class EntropyDetector:
    """
    Detects high-entropy strings that likely represent secrets.

    Implements the Detector protocol.
    """

    name = "entropy"

    def __init__(self, preserve_values: list[str] | None = None) -> None:
        self._preserve: set[str] = set(preserve_values or [])

    def detect(self, content: str, file_path: Path) -> list[DetectionMatch]:
        """
        Find high-entropy strings in content.

        Only runs on file types where secrets are commonly found
        to avoid false positives in large code files.
        """
        if not self._should_scan(file_path):
            return []

        matches: list[DetectionMatch] = []
        for value, start, end in find_high_entropy_strings(content):
            if value in self._preserve:
                continue

            context_start = max(0, start - 40)
            context_end = min(len(content), end + 40)
            context = content[context_start:context_end]

            matches.append(
                DetectionMatch(
                    original=value,
                    category=SensitivityCategory.SECRET,
                    start=start,
                    end=end,
                    context=context,
                    confidence=0.85,
                    detector_name="entropy",
                )
            )

        return matches

    def _should_scan(self, file_path: Path) -> bool:
        """Determine whether entropy analysis is appropriate for this file."""
        if file_path.name in _ENTROPY_RELEVANT_NAMES:
            return True
        return file_path.suffix.lower() in _ENTROPY_RELEVANT_EXTENSIONS
