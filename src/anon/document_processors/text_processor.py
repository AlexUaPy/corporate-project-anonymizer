"""
File processor for text/code/config files.

Handles all plain-text file types: Python, Java, JavaScript,
YAML, JSON, Dockerfile, Jenkinsfile, .env, SQL, Markdown, etc.
"""

from __future__ import annotations

from pathlib import Path

from anon.anonymizers.text_anonymizer import TextAnonymizer, TextRestorer
from anon.domain.interfaces import Anonymizer, Detector, Restorer
from anon.domain.models import FileProcessingResult, MappingDatabase
from anon.utils.logging import get_logger

logger = get_logger(__name__)

# Maximum file size to read fully into memory (10 MB)
MAX_FILE_SIZE = 10 * 1024 * 1024


class TextFileProcessor:
    """
    Processes plain-text files for anonymization and restoration.

    Implements the FileProcessor protocol.
    """

    def can_process(self, file_path: Path) -> bool:
        """Always returns True; text processor is the fallback."""
        return True

    def process_anonymize(
        self,
        source_path: Path,
        dest_path: Path,
        mapping: MappingDatabase,
        detectors: list[Detector],
        anonymizer: Anonymizer,
    ) -> FileProcessingResult:
        """Read, detect, anonymize, and write a text file."""
        result = FileProcessingResult(
            source_path=source_path,
            dest_path=dest_path,
            success=False,
        )

        try:
            file_size = source_path.stat().st_size
            if file_size > MAX_FILE_SIZE:
                logger.warning(
                    "file_too_large",
                    path=str(source_path),
                    size_mb=file_size // (1024 * 1024),
                )
                result.skipped = True
                result.skip_reason = f"File too large ({file_size // (1024*1024)} MB > 10 MB)"
                return result

            content = source_path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            result.error = f"Read error: {e}"
            return result

        # Run all detectors
        all_matches = []
        for detector in detectors:
            try:
                matches = detector.detect(content, source_path)
                all_matches.extend(matches)
            except Exception as e:
                logger.warning(
                    "detector_error",
                    detector=detector.name,
                    path=str(source_path),
                    error=str(e),
                )

        result.matches_found = len(all_matches)

        # Anonymize
        try:
            anonymized_content, replacements = anonymizer.anonymize(
                content, all_matches, mapping
            )
            result.replacements_made = replacements
        except Exception as e:
            result.error = f"Anonymization error: {e}"
            return result

        # Write output
        try:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            dest_path.write_text(anonymized_content, encoding="utf-8")
            result.success = True
        except OSError as e:
            result.error = f"Write error: {e}"

        return result

    def process_restore(
        self,
        source_path: Path,
        dest_path: Path,
        mapping: MappingDatabase,
        restorer: Restorer,
    ) -> FileProcessingResult:
        """Read, restore, and write a text file."""
        result = FileProcessingResult(
            source_path=source_path,
            dest_path=dest_path,
            success=False,
        )

        try:
            content = source_path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            result.error = f"Read error: {e}"
            return result

        try:
            restored_content = restorer.restore(content, mapping)
        except Exception as e:
            result.error = f"Restore error: {e}"
            return result

        try:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            dest_path.write_text(restored_content, encoding="utf-8")
            result.success = True
        except OSError as e:
            result.error = f"Write error: {e}"

        return result
