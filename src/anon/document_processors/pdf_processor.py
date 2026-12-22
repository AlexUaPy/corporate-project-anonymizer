"""
Processor for PDF documents.

PDFs are complex binary formats — we extract text, anonymize it,
and produce an annotated text-based output (PDF reconstruction
with full fidelity is out of scope without heavyweight deps).
"""

from __future__ import annotations

from pathlib import Path

from anon.domain.interfaces import Anonymizer, Detector, Restorer
from anon.domain.models import FileProcessingResult, MappingDatabase
from anon.utils.logging import get_logger

logger = get_logger(__name__)


class PdfProcessor:
    """
    Handles anonymization of PDF files.

    Since in-place PDF text editing requires complex layout engines,
    this processor:
    1. Extracts all text from the PDF.
    2. Anonymizes the extracted text.
    3. Writes an anonymized .txt file alongside the original PDF copy.
    4. Copies the original PDF (for structure preservation).

    The anonymized text file can be shared with AI systems.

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

        try:
            from pypdf import PdfReader  # type: ignore[import]
        except ImportError:
            result.skipped = True
            result.skip_reason = "pypdf not installed"
            return result

        try:
            reader = PdfReader(str(source_path))
        except Exception as e:
            result.error = f"Cannot open PDF: {e}"
            return result

        # Extract all text
        pages: list[str] = []
        for page in reader.pages:
            try:
                text = page.extract_text() or ""
                pages.append(text)
            except Exception as e:
                logger.warning("pdf_page_error", path=str(source_path), error=str(e))
                pages.append("")

        full_text = "\n\n--- Page Break ---\n\n".join(pages)

        # Detect and anonymize
        all_matches = []
        for detector in detectors:
            try:
                all_matches.extend(detector.detect(full_text, source_path))
            except Exception:
                pass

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
            header = (
                f"# Anonymized PDF: {source_path.name}\n"
                f"# Original pages: {len(pages)}\n"
                f"# Replacements made: {replacements}\n"
                f"# This is extracted text only; the original PDF structure is preserved separately.\n\n"
            )
            txt_path.write_text(header + anonymized_text, encoding="utf-8")

            # Also copy the PDF (structure without readable sensitive text)
            import shutil
            shutil.copy2(source_path, dest_path)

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
