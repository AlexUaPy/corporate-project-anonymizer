"""
Processor for Microsoft Word (.docx) documents.

Anonymizes text in paragraphs, tables, headers, footers,
and document metadata (author, company, title).
"""

from __future__ import annotations

from pathlib import Path

from anon.domain.interfaces import Anonymizer, Detector, Restorer
from anon.domain.models import FileProcessingResult, MappingDatabase
from anon.utils.logging import get_logger

logger = get_logger(__name__)


class DocxProcessor:
    """
    Handles anonymization and restoration of .docx files.

    Implements the FileProcessor protocol.
    """

    def can_process(self, file_path: Path) -> bool:
        return file_path.suffix.lower() == ".docx"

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
            import docx  # type: ignore[import]
        except ImportError:
            result.skipped = True
            result.skip_reason = "python-docx not installed"
            return result

        try:
            doc = docx.Document(str(source_path))
        except Exception as e:
            result.error = f"Cannot open docx: {e}"
            return result

        total_replacements = 0

        def _process_paragraph(para: object) -> int:
            """Anonymize text in a paragraph, preserving runs."""
            count = 0
            for run in para.runs:  # type: ignore[attr-defined]
                if not run.text:
                    continue
                matches = []
                for detector in detectors:
                    try:
                        matches.extend(detector.detect(run.text, source_path))
                    except Exception:
                        pass
                if matches:
                    new_text, n = anonymizer.anonymize(run.text, matches, mapping)
                    run.text = new_text
                    count += n
            return count

        # Process body paragraphs
        for para in doc.paragraphs:
            total_replacements += _process_paragraph(para)

        # Process tables
        for table in doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    for para in cell.paragraphs:
                        total_replacements += _process_paragraph(para)

        # Process headers and footers
        for section in doc.sections:
            for container in [
                section.header,
                section.footer,
                section.even_page_header,
                section.even_page_footer,
            ]:
                if container is not None:
                    for para in container.paragraphs:
                        total_replacements += _process_paragraph(para)

        # Anonymize document metadata
        core_props = doc.core_properties
        for attr in ("author", "company", "title", "subject", "comments", "last_modified_by"):
            try:
                val = getattr(core_props, attr, None)
                if val and isinstance(val, str):
                    matches = []
                    for detector in detectors:
                        try:
                            matches.extend(detector.detect(val, source_path))
                        except Exception:
                            pass
                    if matches:
                        new_val, n = anonymizer.anonymize(val, matches, mapping)
                        setattr(core_props, attr, new_val)
                        total_replacements += n
                    elif attr in ("author", "company"):
                        # Always scrub author/company even if not detected
                        setattr(core_props, attr, "anonymous")
            except Exception:
                pass

        result.replacements_made = total_replacements

        try:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            doc.save(str(dest_path))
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
            import docx  # type: ignore[import]
        except ImportError:
            result.skipped = True
            result.skip_reason = "python-docx not installed"
            return result

        try:
            doc = docx.Document(str(source_path))
        except Exception as e:
            result.error = f"Cannot open docx: {e}"
            return result

        def _restore_paragraph(para: object) -> None:
            for run in para.runs:  # type: ignore[attr-defined]
                if run.text:
                    run.text = restorer.restore(run.text, mapping)

        for para in doc.paragraphs:
            _restore_paragraph(para)

        for table in doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    for para in cell.paragraphs:
                        _restore_paragraph(para)

        for section in doc.sections:
            for container in [section.header, section.footer]:
                if container is not None:
                    for para in container.paragraphs:
                        _restore_paragraph(para)

        try:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            doc.save(str(dest_path))
            result.success = True
        except Exception as e:
            result.error = f"Save error: {e}"

        return result
