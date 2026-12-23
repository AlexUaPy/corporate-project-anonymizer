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

import hashlib
import shutil
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Callable

from anon.application import review, structure
from anon.anonymizers.text_anonymizer import MappingPlan, TextAnonymizer, TextRestorer, spans
from anon.detectors.custom_detector import CustomRulesDetector
from anon.detectors.entropy_detector import EntropyDetector
from anon.detectors.regex_detector import RegexDetector
from anon.document_processors.content import scan_chunks
from anon.document_processors.docx_processor import DocxProcessor
from anon.document_processors.pdf_processor import PdfProcessor
from anon.document_processors.text_processor import MAX_FILE_SIZE, TextFileProcessor
from anon.document_processors.xlsx_processor import XlsxProcessor
from anon.domain.interfaces import Detector, FileProcessor
from anon.domain.models import (
    DetectionMatch,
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


SAFE_THRESHOLD = 0.90


def _snapshot(paths: list[Path]) -> dict[Path, bytes]:
    result = {}
    for path in paths:
        with path.open("rb") as stream:
            result[path] = hashlib.file_digest(stream, "sha256").digest()
    return result


class ConfidentDetector:
    """Apply the same confidence policy during discovery and rendering."""
    def __init__(self, detector: Detector) -> None:
        self.detector = detector
        self.name = detector.name

    def detect(self, content: str, file_path: Path) -> list[DetectionMatch]:
        return [hit for hit in self.detector.detect(content, file_path)
                if hit.confidence >= SAFE_THRESHOLD]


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

        self._layout = CustomRulesDetector(
            RulesConfig(company_names=self._rules.company_names, domains=self._rules.domains,
                        usernames=self._rules.usernames), preserve_values=self._rules.preserve_values)
        # Build detector stack
        self._detectors: list[Detector] = [
            RegexDetector(preserve_values=self._rules.preserve_values),
            EntropyDetector(preserve_values=self._rules.preserve_values),
        ]
        if any((self._rules.company_names, self._rules.domains, self._rules.usernames,
                self._rules.custom_regex)):
            self._detectors.append(
                CustomRulesDetector(self._rules, preserve_values=self._rules.preserve_values)
            )

        if mode == ProcessingMode.SAFE:
            self._detectors = [ConfidentDetector(detector) for detector in self._detectors]

        # Build processor chain (order matters: specific before generic)
        self._doc_processors: list[FileProcessor] = [
            DocxProcessor(),
            XlsxProcessor(),
            PdfProcessor(),
        ]
        self._text_processor = TextFileProcessor()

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
        source, dest = source.resolve(), dest.resolve()
        if not source.is_dir() or dest.is_relative_to(source) or source.is_relative_to(dest):
            raise ValueError("Choose different, non-overlapping directories")
        if dest.exists() and any(dest.iterdir()):
            raise ValueError("Output directory must be empty")
        files = collect_files(source, self._rules.ignore_patterns)
        targets: set[Path] = set()
        for path in files:
            target = path.with_suffix(".anonymized.txt") if path.suffix.lower() == ".pdf" else path
            if target in targets:
                raise ValueError("Conflicting output file names")
            targets.add(target)
        mapping = MappingDatabase(project_name=source.name)
        snapshot = _snapshot(files) if self._mode == ProcessingMode.INTERACTIVE else None

        def check_preview() -> None:
            if snapshot is not None:
                current = collect_files(source, self._rules.ignore_patterns)
                if _snapshot(current) != snapshot:
                    raise ValueError("Input changed since preview. Run again.")

        failures, paths = self._plan(source, files, mapping)
        check_preview()
        if dest.exists() and any(dest.iterdir()):
            raise ValueError("Output directory changed since preview")
        dest.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=dest, prefix=".pending-") as tmp:
            stage = Path(tmp)
            (stage / "share").mkdir()
            result = self._stage(source, stage / "share", files, mapping, failures, progress_callback, paths)
            if not result.failed_files:
                check_preview()
                risks = review.review(source, stage / "share", result.file_results, mapping, self._rules)
                if risks:
                    logger.warning("manual_review_required", findings=len(risks),
                                   location="private mapping metadata.review_v1")
                structure.verify(stage / "share", result.file_results, self._layout)
                from anon.application.gate import record
                record(stage / "share", result.file_results, mapping, self._rules)
                save_mapping(mapping, stage / "private")
                (stage / "private").rename(dest / "private")
                (stage / "share").rename(dest / "share")
                result.mapping_path = dest / "private" / MAPPING_FILENAME
            for item in result.file_results:
                item.dest_path = dest / item.dest_path.relative_to(stage)
            return result

    def _plan(
        self, source: Path, files: list[Path], mapping: MappingDatabase,
    ) -> tuple[dict[Path, str], dict[Path, Path]]:
        # Discover in stable order. No worker may allocate or change a token.
        plan = MappingPlan()
        counts: Counter[str] = Counter()
        changed: set[Path] = set()
        eligible: list[Path] = []
        excluded = 0
        failures: dict[Path, str] = {}
        for path in sorted(files):
            if path.name.casefold() in _ALWAYS_SKIP:
                excluded += 1
                continue
            try:
                if not is_document_file(path):
                    if is_binary_file(path):
                        if is_text_file(path):
                            raise ValueError("Invalid text encoding")
                        excluded += 1
                        continue
                    if path.stat().st_size > MAX_FILE_SIZE:
                        raise ValueError("Text file exceeds the processing limit")
                eligible.append(path)
                for chunk in scan_chunks(path, planning=True):
                    if not chunk:
                        continue
                    hits = [m for detector in self._detectors for m in detector.detect(chunk, path)]
                    selected = spans(chunk, hits)
                    plan.observe(chunk, selected)
                    if selected:
                        changed.add(path)
                        counts.update(m.category.value for m in selected)
            except Exception as exc:
                failures[path] = f"Planning failed ({type(exc).__name__})"
        parts = structure.plan_paths(source, eligible, self._layout, plan, counts, changed)
        plan.allocate(mapping)
        paths = structure.output_paths(source, eligible, parts, mapping)
        if self._mode == ProcessingMode.INTERACTIVE:
            if failures:
                raise ValueError("Preview incomplete. No output published.")
            summary = (f"Preview: {len(files)} files, {excluded} excluded, "
                       f"{len(changed)} with matches, {sum(counts.values())} replacements")
            details = [f"{category}: {count}" for category, count in sorted(counts.items())]
            if not self._confirm_callback or not self._confirm_callback(summary, details):
                raise ValueError("Cancelled. No output published.")
        return failures, paths

    def _stage(
        self, source: Path, dest: Path, files: list[Path], mapping: MappingDatabase,
        failures: dict[Path, str], progress_callback: Callable[[FileProcessingResult], None] | None,
        paths: dict[Path, Path],
    ) -> ProjectProcessingResult:
        logger.info("discovered_files", count=len(files), source=str(source))

        aggregate = ProjectProcessingResult(total_files=len(files))

        anonymizer = TextAnonymizer(mapping)

        # Create shared ancestors serially before Windows workers write siblings.
        for directory in sorted({rel.parent for rel in paths.values()}):
            (dest / directory).mkdir(parents=True, exist_ok=True)

        def _process_one(file_path: Path) -> FileProcessingResult:
            rel = paths.get(file_path, file_path.relative_to(source))
            dest_path = dest / rel

            if file_path in failures:
                return FileProcessingResult(
                    source_path=file_path, dest_path=dest_path, success=False,
                    error=failures[file_path],
                )

            # Skip the mapping file itself
            if file_path.name.casefold() in _ALWAYS_SKIP:
                r = FileProcessingResult(
                    source_path=file_path,
                    dest_path=dest_path,
                    success=True,
                    skipped=True,
                    skip_reason="Mapping file",
                )
                return r

            try:
                if not is_document_file(file_path) and is_binary_file(file_path):
                    if is_text_file(file_path):
                        raise ValueError("Invalid text encoding or binary content")
                    return FileProcessingResult(
                        source_path=file_path, dest_path=dest_path, success=True,
                        skipped=True, skip_reason="Unverified binary excluded",
                    )
                return self._get_processor(file_path).process_anonymize(
                    file_path, dest_path, mapping, self._detectors, anonymizer
                )
            except Exception as exc:
                return FileProcessingResult(
                    source_path=file_path, dest_path=dest_path, success=False,
                    error=f"Processing failed ({type(exc).__name__})",
                )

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

        aggregate.file_results.sort(key=lambda item: item.source_path)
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

        source, dest = source.resolve(), dest.resolve()
        if dest.is_relative_to(source) or source.is_relative_to(dest):
            raise ValueError("Choose different, non-overlapping directories")
        mapping = load_mapping(source)
        restorer = TextRestorer(mapping)
        if (source / "private" / MAPPING_FILENAME).is_file():
            source = source / "share"
            if not source.is_dir():
                raise ValueError("Missing share directory")
        dest.mkdir(parents=True, exist_ok=True)

        files = collect_files(source, self._rules.ignore_patterns)
        aggregate = ProjectProcessingResult(total_files=len(files))

        paths = structure.restore_paths(source, dest, files, mapping, restorer)

        for directory in sorted({rel.parent for rel in paths.values()}):
            (dest / directory).mkdir(parents=True, exist_ok=True)

        def _restore_one(file_path: Path) -> FileProcessingResult:
            rel = paths[file_path]
            dest_path = dest / rel

            if file_path.name.casefold() in _ALWAYS_SKIP:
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

            record = mapping.metadata.get("python_imports_v1", {}).get(
                file_path.relative_to(source).as_posix())
            inverse = review.ImportRestorer(restorer, record) if record else restorer
            return self._get_processor(file_path).process_restore(
                file_path, dest_path, mapping, inverse
            )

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
        if not source.is_dir():
            raise ValueError("Scan requires a project directory")

        files = collect_files(source, self._rules.ignore_patterns)
        scan_result = ScanResult(total_files=len(files))

        for file_path in files:
            if file_path.name.casefold() in _ALWAYS_SKIP:
                scan_result.unchecked_files += 1
                continue
            try:
                if not is_document_file(file_path) and is_binary_file(file_path):
                    scan_result.unchecked_files += 1
                    continue
                all_matches = []
                for content in scan_chunks(file_path):
                    for detector in self._detectors:
                        all_matches.extend(detector.detect(content, file_path))
            except Exception as exc:
                raise ValueError(f"Scan incomplete ({type(exc).__name__})") from exc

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

    def _get_processor(self, file_path: Path) -> FileProcessor:
        """Return the appropriate processor for a file type."""
        for proc in self._doc_processors:
            if proc.can_process(file_path):
                return proc
        return self._text_processor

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
