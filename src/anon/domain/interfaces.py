"""
Domain interfaces (protocols) for the anonymization system.

Defines contracts that all implementations must satisfy.
Using Protocol for structural subtyping (duck typing with type safety).
"""

from __future__ import annotations

from pathlib import Path
from typing import Protocol, runtime_checkable

from anon.domain.models import (
    DetectionMatch,
    MappingDatabase,
    FileProcessingResult,
)


@runtime_checkable
class Detector(Protocol):
    """Protocol for sensitive data detectors."""

    @property
    def name(self) -> str:
        """Unique name of this detector."""
        ...

    def detect(self, content: str, file_path: Path) -> list[DetectionMatch]:
        """
        Detect sensitive values in content.

        Args:
            content: Text content to scan.
            file_path: Path of the file being scanned (for context).

        Returns:
            List of detected matches, possibly empty.
        """
        ...


@runtime_checkable
class Anonymizer(Protocol):
    """Protocol for anonymizing detected values."""

    def anonymize(
        self,
        content: str,
        matches: list[DetectionMatch],
        mapping: MappingDatabase,
    ) -> tuple[str, int]:
        """
        Replace sensitive values in content.

        Args:
            content: Text content to anonymize.
            matches: Detected matches to replace.
            mapping: Mapping database (mutated in-place with new entries).

        Returns:
            Tuple of (anonymized_content, number_of_replacements).
        """
        ...


@runtime_checkable
class Restorer(Protocol):
    """Protocol for restoring anonymized values."""

    def restore(self, content: str, mapping: MappingDatabase) -> str:
        """
        Replace anonymized values with original values.

        Args:
            content: Anonymized text content.
            mapping: Mapping database with original values.

        Returns:
            Restored content with original values.
        """
        ...


@runtime_checkable
class FileProcessor(Protocol):
    """Protocol for file-type-specific processors."""

    def can_process(self, file_path: Path) -> bool:
        """Return True if this processor handles this file type."""
        ...

    def process_anonymize(
        self,
        source_path: Path,
        dest_path: Path,
        mapping: MappingDatabase,
        detectors: list[Detector],
        anonymizer: Anonymizer,
    ) -> FileProcessingResult:
        """Anonymize a file and write to dest_path."""
        ...

    def process_restore(
        self,
        source_path: Path,
        dest_path: Path,
        mapping: MappingDatabase,
        restorer: Restorer,
    ) -> FileProcessingResult:
        """Restore a file and write to dest_path."""
        ...
