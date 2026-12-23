"""
Processor for Microsoft Excel (.xlsx) documents.

Anonymizes text in all cells across all worksheets,
and scrubs workbook metadata.
"""

from __future__ import annotations

from pathlib import Path

from anon.document_processors.excel_refs import rewrite

from anon.domain.interfaces import Anonymizer, Detector, Restorer
from anon.domain.models import FileProcessingResult, MappingDatabase
from anon.utils.logging import get_logger

logger = get_logger(__name__)


class XlsxProcessor:
    """
    Handles anonymization and restoration of .xlsx files.

    Implements the FileProcessor protocol.
    """

    def can_process(self, file_path: Path) -> bool:
        return file_path.suffix.lower() == ".xlsx"

    def process_anonymize(
        self,
        source_path: Path,
        dest_path: Path,
        mapping: MappingDatabase,
        detectors: list[Detector],
        anonymizer: Anonymizer,
    ) -> FileProcessingResult:
        result = FileProcessingResult(
            source_path=source_path,
            dest_path=dest_path,
            success=False,
        )

        try:
            import openpyxl
        except ImportError:
            result.error = "openpyxl not installed"
            return result

        try:
            wb = openpyxl.load_workbook(str(source_path))
        except Exception as e:
            result.error = f"Cannot open xlsx: {e}"
            return result

        total_replacements = 0

        def transform(text: str) -> str:
            nonlocal total_replacements
            matches = [hit for detector in detectors for hit in detector.detect(text, source_path)]
            value, count = anonymizer.anonymize(text, matches, mapping)
            total_replacements += count
            return value

        rewrite(wb, transform)

        # Scrub workbook metadata
        props = wb.properties
        for attr in ("creator", "lastModifiedBy", "company", "title", "subject", "description",
                     "keywords", "category", "identifier", "contentStatus"):
            try:
                if getattr(props, attr, None):
                    setattr(props, attr, "anonymous")
            except Exception as exc:
                raise ValueError("Cannot clear workbook metadata") from exc

        result.replacements_made = total_replacements

        try:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            wb.save(str(dest_path))
            result.success = True
        except Exception as e:
            result.error = f"Save error: {e}"

        return result

    def process_restore(
        self,
        source_path: Path,
        dest_path: Path,
        mapping: MappingDatabase,
        restorer: Restorer,
    ) -> FileProcessingResult:
        result = FileProcessingResult(
            source_path=source_path,
            dest_path=dest_path,
            success=False,
        )

        try:
            import openpyxl
        except ImportError:
            result.error = "openpyxl not installed"
            return result

        try:
            wb = openpyxl.load_workbook(str(source_path))
        except Exception as e:
            result.error = f"Cannot open xlsx: {e}"
            return result

        try:
            rewrite(wb, lambda text: restorer.restore(text, mapping))
        except Exception as exc:
            result.error = f"Workbook restore failed ({type(exc).__name__})"
            return result

        try:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            wb.save(str(dest_path))
            result.success = True
        except Exception as e:
            result.error = f"Save error: {e}"

        return result
