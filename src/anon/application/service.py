"""
Application service: orchestrates the full anonymization pipeline.

This is the central use-case layer. It coordinates:
- file discovery
- parallel processing
- detector/anonymizer invocation
- mapping persistence

Follows Clean Architecture: domain models and interfaces are injected,
no direct infrastructure dependencies.
"""

from __future__ import annotations

import shutil
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable

from anon.anonymizers.text_anonymizer import TextAnonymizer, TextRestorer
from anon.detectors.custom_detector import CustomRulesDetector
from anon.detectors.entropy_detector import EntropyDetector
from anon.detectors.regex_detector import RegexDetector
from anon.document_processors.docx_processor import DocxProcessor
from anon.document_processors.pdf_processor import PdfProcessor
from anon.document_processors.text_processor import TextFileProcessor
from anon.document_processors.xlsx_processor import XlsxProcessor
from anon.domain.interfaces import Detector, FileProcessor
from anon.domain.models import (
    FileProcessingResult,
    MappingDatabase,
    ProcessingMode,
    ProjectProcessingResult,
    ScanResult,
)
from anon.infrastructure.mapping_store import MAPPING_FILENAME, load_mapping, save_mapping
from anon.rules.config import RulesConfig
from anon.utils.files import (
    collect_files,
    is_binary_file,
    is_document_file,
    is_text_file,
)
from anon.utils.logging import get_logger

logger = get_logger(__name__)

# The mapping file itself must never be processed
_ALWAYS_SKIP = frozenset({MAPPING_FILENAME})


class AnonymizationService:
    """
    Orchestrates the full anonymization pipeline for a project.

    Designed for a single use: instantiate per command invocation.
    """

    def __init__(
        self,
        rules_config: RulesConfig | None = None,
        mode: ProcessingMode = ProcessingMode.AUTOMATIC,
        workers: int = 4,
        verbose: bool = False,
        confirm_callback: Callable[[str, list[str]], bool] | None = None,
    ) -> None:
        self._rules = rules_config or RulesConfig.empty()
        self._mode = mode
        self._workers = max(1, workers)
        self._verbose = verbose
        self._confirm_callback = confirm_callback

        # Build detector stack
        self._detectors: list[Detector] = [
            RegexDetector(preserve_values=self._rules.preserve_values),
            EntropyDetector(preserve_values=self._rules.preserve_values),
        ]
        if self._rules.company_names or self._rules.domains or self._rules.custom_regex:
            self._detectors.append(
                CustomRulesDetector(self._rules, preserve_values=self._rules.preserve_values)
            )

        # Build processor chain (order matters: specific before generic)
        self._doc_processors: list[FileProcessor] = [
            DocxProcessor(),
            XlsxProcessor(),
            PdfProcessor(),
        ]
        self._text_processor = TextFileProcessor()
        self._anonymizer = TextAnonymizer()
        self._restorer = TextRestorer()

    def anonymize_project(
        self,
        source: Path,
        dest: Path,
        progress_callback: Callable[[FileProcessingResult], None] | None = None,
    ) -> ProjectProcessingResult:
        """
        Anonymize an entire project directory.

        Args:
            source: Source project root.
            dest: Destination directory (must not exist or be empty).
            progress_callback: Called after each file is processed.

        Returns:
            ProjectProcessingResult with aggregate statistics.
        """
        if not source.exists():
            raise ValueError(f"Source path does not exist: {source}")
        if source == dest:
            raise ValueError("Source and destination must be different paths")

        dest.mkdir(parents=True, exist_ok=True)

        mapping = MappingDatabase(project_name=source.name)

        files = collect_files(source, self._rules.ignore_patterns)
        logger.info("discovered_files", count=len(files), source=str(source))

        aggregate = ProjectProcessingResult(total_files=len(files))

        def _process_one(file_path: Path) -> FileProcessingResult:
            rel = file_path.relative_to(source)
            dest_path = dest / rel

            # Skip the mapping file itself
            if file_path.name in _ALWAYS_SKIP:
                r = FileProcessingResult(
                    source_path=file_path,
                    dest_path=dest_path,
                    success=True,
                    skipped=True,
                    skip_reason="Mapping file",
                )
                return r

            # Skip binary files (copy them as-is)
            if not is_document_file(file_path) and not is_text_file(file_path):
                if is_binary_file(file_path):
                    return self._copy_binary(file_path, dest_path)

            return self._anonymize_file(file_path, dest_path, mapping)

        if self._workers == 1:
            for file_path in files:
                result = _process_one(file_path)
                self._update_aggregate(aggregate, result)
                if progress_callback:
                    progress_callback(result)
        else:
            with ThreadPoolExecutor(max_workers=self._workers) as executor:
                futures = {executor.submit(_process_one, fp): fp for fp in files}
                for future in as_completed(futures):
                    try:
                        result = future.result()
                    except Exception as e:
                        fp = futures[future]
                        result = FileProcessingResult(
                            source_path=fp,
                            dest_path=dest / fp.relative_to(source),
                            success=False,
                            error=str(e),
                        )
                    self._update_aggregate(aggregate, result)
                    if progress_callback:
                        progress_callback(result)

        mapping_path = save_mapping(mapping, dest)
        aggregate.mapping_path = mapping_path

        logger.info(
            "anonymization_complete",
            processed=aggregate.processed_files,
            skipped=aggregate.skipped_files,
            failed=aggregate.failed_files,
            replacements=aggregate.total_replacements,
        )
        return aggregate

    def restore_project(
        self,
        source: Path,
        dest: Path,
        progress_callback: Callable[[FileProcessingResult], None] | None = None,
    ) -> ProjectProcessingResult:
        """
        Restore an anonymized project to original values.

        Args:
            source: Anonymized project root (must contain mapping file).
            dest: Destination directory for restored project.
        """
        if not source.exists():
            raise ValueError(f"Source path does not exist: {source}")

        mapping = load_mapping(source)
        dest.mkdir(parents=True, exist_ok=True)

        files = collect_files(source, self._rules.ignore_patterns)
        aggregate = ProjectProcessingResult(total_files=len(files))

        def _restore_one(file_path: Path) -> FileProcessingResult:
            rel = file_path.relative_to(source)
            dest_path = dest / rel

            if file_path.name in _ALWAYS_SKIP:
                return FileProcessingResult(
                    source_path=file_path,
                    dest_path=dest_path,
                    success=True,
                    skipped=True,
                    skip_reason="Mapping file",
                )

            if not is_document_file(file_path) and not is_text_file(file_path):
                if is_binary_file(file_path):
                    return self._copy_binary(file_path, dest_path)

            return self._restore_file(file_path, dest_path, mapping)

        if self._workers == 1:
            for file_path in files:
                result = _restore_one(file_path)
                self._update_aggregate(aggregate, result)
                if progress_callback:
                    progress_callback(result)
        else:
            with ThreadPoolExecutor(max_workers=self._workers) as executor:
                futures = {executor.submit(_restore_one, fp): fp for fp in files}
                for future in as_completed(futures):
                    try:
                        result = future.result()
                    except Exception as e:
                        fp = futures[future]
                        result = FileProcessingResult(
                            source_path=fp,
                            dest_path=dest / fp.relative_to(source),
                            success=False,
                            error=str(e),
                        )
                    self._update_aggregate(aggregate, result)
                    if progress_callback:
                        progress_callback(result)

        logger.info("restore_complete", processed=aggregate.processed_files)
        return aggregate

    def scan_project(self, source: Path) -> ScanResult:
        """
        Scan a project and report sensitive data found without modifying anything.
        """
        if not source.exists():
            raise ValueError(f"Source path does not exist: {source}")

        files = collect_files(source, self._rules.ignore_patterns)
        scan_result = ScanResult(total_files=len(files))

        for file_path in files:
            if file_path.name in _ALWAYS_SKIP:
                continue
            if not is_text_file(file_path) and not is_document_file(file_path):
                continue
            if is_binary_file(file_path):
                continue

            try:
                content = file_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            all_matches = []
            for detector in self._detectors:
                try:
                    all_matches.extend(detector.detect(content, file_path))
                except Exception:
                    pass

            if all_matches:
                scan_result.files_with_sensitive_data += 1
                scan_result.total_matches += len(all_matches)
                scan_result.file_matches[str(file_path)] = all_matches
                for match in all_matches:
                    cat = match.category.value
                    scan_result.matches_by_category[cat] = (
                        scan_result.matches_by_category.get(cat, 0) + 1
                    )

        return scan_result

    # ── Private helpers ───────────────────────────────────────────────────────

    def _anonymize_file(
        self, source_path: Path, dest_path: Path, mapping: MappingDatabase
    ) -> FileProcessingResult:
        """Dispatch file to appropriate processor for anonymization."""
        processor = self._get_processor(source_path)
        return processor.process_anonymize(
            source_path, dest_path, mapping, self._detectors, self._anonymizer
        )

    def _restore_file(
        self, source_path: Path, dest_path: Path, mapping: MappingDatabase
    ) -> FileProcessingResult:
        """Dispatch file to appropriate processor for restoration."""
        processor = self._get_processor(source_path)
        return processor.process_restore(
            source_path, dest_path, mapping, self._restorer
        )

    def _get_processor(self, file_path: Path) -> FileProcessor:
        """Return the appropriate processor for a file type."""
        for proc in self._doc_processors:
            if proc.can_process(file_path):
                return proc  # type: ignore[return-value]
        return self._text_processor  # type: ignore[return-value]

    def _copy_binary(self, source_path: Path, dest_path: Path) -> FileProcessingResult:
        """Copy a binary file without modification."""
        try:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source_path, dest_path)
            return FileProcessingResult(
                source_path=source_path,
                dest_path=dest_path,
                success=True,
                skipped=True,
                skip_reason="Binary file (copied as-is)",
            )
        except OSError as e:
            return FileProcessingResult(
                source_path=source_path,
                dest_path=dest_path,
                success=False,
                error=str(e),
            )

    @staticmethod
    def _update_aggregate(
        aggregate: ProjectProcessingResult, result: FileProcessingResult
    ) -> None:
        aggregate.file_results.append(result)
        if result.skipped:
            aggregate.skipped_files += 1
        elif result.success:
            aggregate.processed_files += 1
            aggregate.total_replacements += result.replacements_made
        else:
            aggregate.failed_files += 1
