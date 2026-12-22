"""
Processor for PDF documents.

PDFs are complex binary formats — we extract text, anonymize it,
and produce an annotated text-based output (PDF reconstruction
with full fidelity is out of scope without heavyweight deps).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from anon.domain.interfaces import Anonymizer, Detector, Restorer
from anon.domain.models import FileProcessingResult, MappingDatabase
from anon.utils.logging import get_logger

logger = get_logger(__name__)


def pdf_text(reader: Any) -> str:
    pages = [page.extract_text() or "" for page in reader.pages]
    if not pages or any(not page.strip() for page in pages):
        raise ValueError("PDF page has no extractable text")
    return "\n\n--- Page Break ---\n\n".join(pages)


def read_pdf(path: Path) -> str:
    from pypdf import PdfReader
    return pdf_text(PdfReader(str(path)))


class PdfProcessor:
    """
    Handles anonymization of PDF files.

    Since in-place PDF text editing requires complex layout engines,
    this processor:
    1. Extracts all text from the PDF.
    2. Anonymizes the extracted text.
    3. Writes only the processed text.

    Implements the FileProcessor protocol.
    """

    def can_process(self, file_path: Path) -> bool:
        return file_path.suffix.lower() == ".pdf"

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

        full_text = read_pdf(source_path)
        all_matches = []
        for detector in detectors:
            all_matches.extend(detector.detect(full_text, source_path))

        result.matches_found = len(all_matches)

        try:
            anonymized_text, replacements = anonymizer.anonymize(full_text, all_matches, mapping)
            result.replacements_made = replacements
        except Exception as e:
            result.error = f"Anonymization error: {e}"
            return result

        # Write anonymized text file
        try:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            txt_path = dest_path.with_suffix(".anonymized.txt")
            txt_path.write_bytes(anonymized_text.encode("utf-8"))
            result.dest_path = txt_path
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
        """
        Restore anonymized PDF text file.

        Restores the .anonymized.txt file if present.
        """
        result = FileProcessingResult(
            source_path=source_path,
            dest_path=dest_path,
            success=False,
        )

        txt_path = source_path.with_suffix(".anonymized.txt")
        if not txt_path.exists():
            # Just copy the PDF as-is
            import shutil
            try:
                dest_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source_path, dest_path)
                result.success = True
                result.skipped = True
                result.skip_reason = "No anonymized text file found; PDF copied as-is"
            except OSError as e:
                result.error = str(e)
            return result

        try:
            content = txt_path.read_text(encoding="utf-8")
            restored = restorer.restore(content, mapping)
            dest_txt = dest_path.with_suffix(".restored.txt")
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            dest_txt.write_text(restored, encoding="utf-8")
            result.success = True
        except Exception as e:
            result.error = str(e)

        return result
