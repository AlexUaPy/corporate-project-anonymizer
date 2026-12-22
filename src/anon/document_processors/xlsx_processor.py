"""
Processor for Microsoft Excel (.xlsx) documents.

Anonymizes text in all cells across all worksheets,
and scrubs workbook metadata.
"""

from __future__ import annotations

from pathlib import Path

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
            import openpyxl  # type: ignore[import]
        except ImportError:
            result.skipped = True
            result.skip_reason = "openpyxl not installed"
            return result

        try:
            wb = openpyxl.load_workbook(str(source_path))
        except Exception as e:
            result.error = f"Cannot open xlsx: {e}"
            return result

        total_replacements = 0

        for sheet in wb.worksheets:
            for row in sheet.iter_rows():
                for cell in row:
                    if cell.value is None or not isinstance(cell.value, str):
                        continue
                    matches = []
                    for detector in detectors:
                        try:
                            matches.extend(detector.detect(cell.value, source_path))
                        except Exception:
                            pass
                    if matches:
                        new_val, n = anonymizer.anonymize(cell.value, matches, mapping)
                        cell.value = new_val
                        total_replacements += n

        # Scrub workbook metadata
        props = wb.properties
        for attr in ("creator", "lastModifiedBy", "company", "title", "subject", "description"):
            try:
                if getattr(props, attr, None):
                    setattr(props, attr, "anonymous")
            except Exception:
                pass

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
            import openpyxl  # type: ignore[import]
        except ImportError:
            result.skipped = True
            result.skip_reason = "openpyxl not installed"
            return result

        try:
            wb = openpyxl.load_workbook(str(source_path))
        except Exception as e:
            result.error = f"Cannot open xlsx: {e}"
            return result

        for sheet in wb.worksheets:
            for row in sheet.iter_rows():
                for cell in row:
                    if cell.value and isinstance(cell.value, str):
                        cell.value = restorer.restore(cell.value, mapping)

        try:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            wb.save(str(dest_path))
            result.success = True
        except Exception as e:
            result.error = f"Save error: {e}"

        return result
