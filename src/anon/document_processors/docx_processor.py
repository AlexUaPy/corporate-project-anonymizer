"""
Processor for Microsoft Word (.docx) documents.

Anonymizes text in paragraphs, tables, headers, footers,
and document metadata (author, company, title).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from anon.anonymizers.text_anonymizer import spans

from anon.document_processors.content import CORE_FIELDS, paragraphs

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
            import docx
        except ImportError:
            result.error = "python-docx not installed"
            return result

        try:
            doc = docx.Document(str(source_path))
        except Exception as e:
            result.error = f"Cannot open docx: {e}"
            return result

        total_replacements = 0

        def _process_paragraph(para: Any) -> int:
            text = para.text
            if not text:
                return 0
            matches = [m for detector in detectors for m in detector.detect(text, source_path)]
            expected, count = anonymizer.anonymize(text, matches, mapping)
            if not count:
                return 0
            runs = para.runs
            if "".join(run.text for run in runs) != text:
                raise ValueError("Unsupported inline Word content")
            # Edits from the right keep all earlier character offsets valid.
            offsets = []
            offset = 0
            for run in runs:
                offsets.append((offset, offset + len(run.text), run))
                offset += len(run.text)
            for hit in reversed(spans(text, matches)):
                for left, right, run in offsets:
                    if left >= hit.end or right <= hit.start or left == right:
                        continue
                    token = mapping.entries[hit.original].anonymized if left <= hit.start else ""
                    run.text = run.text[:max(0, hit.start-left)] + token + run.text[hit.end-left:]
            if para.text != expected:
                raise ValueError("Word text projection failed")
            return count

        for para in paragraphs(doc):
            total_replacements += _process_paragraph(para)

        # Anonymize document metadata
        core_props = doc.core_properties
        for attr in CORE_FIELDS:
            val = getattr(core_props, attr, None)
            if val and isinstance(val, str):
                matches = []
                for detector in detectors:
                    matches.extend(detector.detect(val, source_path))
                if matches:
                    new_val, n = anonymizer.anonymize(val, matches, mapping)
                    setattr(core_props, attr, new_val)
                    total_replacements += n
                elif attr in ("author", "company"):
                    setattr(core_props, attr, "anonymous")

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
            import docx
        except ImportError:
            result.error = "python-docx not installed"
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

        for para in paragraphs(doc):
            _restore_paragraph(para)

        try:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            doc.save(str(dest_path))
            result.success = True
        except Exception as e:
            result.error = f"Save error: {e}"

        return result
