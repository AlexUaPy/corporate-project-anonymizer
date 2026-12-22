"""
Persistence layer for the mapping database.

Uses plain JSON for maximum portability and human readability.
The mapping file is always stored alongside the anonymized project.
"""

from __future__ import annotations

import json
from pathlib import Path

from anon.domain.models import AnonymizationEntry, MappingDatabase, SensitivityCategory
from anon.utils.logging import get_logger

logger = get_logger(__name__)

MAPPING_FILENAME = ".anon_mapping.json"


def save_mapping(mapping: MappingDatabase, dest_dir: Path) -> Path:
    """
    Persist the mapping database to a JSON file in dest_dir.

    Args:
        mapping: The mapping database to save.
        dest_dir: Directory where the mapping file will be written.

    Returns:
        Path to the written mapping file.
    """
    dest_dir.mkdir(parents=True, exist_ok=True)
    mapping_path = dest_dir / MAPPING_FILENAME

    data = {
        "version": mapping.version,
        "project_name": mapping.project_name,
        "counters": mapping.counters,
        "metadata": mapping.metadata,
        "entries": {
            original: {
                "original": entry.original,
                "anonymized": entry.anonymized,
                "category": entry.category.value,
                "counter": entry.counter,
            }
            for original, entry in mapping.entries.items()
        },
    }

    mapping_path.write_text(
        json.dumps(data, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    logger.info(
        "mapping_saved",
        path=str(mapping_path),
        entries=len(mapping.entries),
    )
    return mapping_path


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key in mapping")
        result[key] = value
    return result


def load_mapping(source_dir: Path) -> MappingDatabase:
    """
    Load a mapping database from a JSON file in source_dir.

    Args:
        source_dir: Directory containing the mapping file.

    Returns:
        Loaded MappingDatabase.

    Raises:
        FileNotFoundError: If no mapping file is found.
        ValueError: If the mapping file is malformed.
    """
    mapping_path = source_dir / MAPPING_FILENAME
    private = source_dir / "private" / MAPPING_FILENAME
    if private.is_file():
        if mapping_path.exists():
            raise ValueError("Ambiguous mapping layout")
        mapping_path = private

    if not mapping_path.exists():
        raise FileNotFoundError(
            f"No mapping file found at {mapping_path}. "
            "Was this directory anonymized with 'anon anonymize'?"
        )

    try:
        data = json.loads(mapping_path.read_text(encoding="utf-8"), object_pairs_hook=_unique_keys)
    except json.JSONDecodeError as e:
        raise ValueError(f"Malformed mapping file at {mapping_path}: {e}") from e

    entries: dict[str, AnonymizationEntry] = {}
    if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
        raise ValueError("Invalid mapping structure")
    used: set[str] = set()
    for original, entry_data in data["entries"].items():
        try:
            entries[original] = AnonymizationEntry(
                original=entry_data["original"],
                anonymized=entry_data["anonymized"],
                category=SensitivityCategory(entry_data["category"]),
                counter=entry_data["counter"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("Invalid mapping entry") from exc
        item = entries[original]
        if not original or item.original != original or not item.anonymized or item.anonymized in used:
            raise ValueError("Inconsistent or ambiguous mapping")
        used.add(item.anonymized)

    mapping = MappingDatabase(
        version=data.get("version", "1.0"),
        project_name=data.get("project_name", ""),
        entries=entries,
        counters=data.get("counters", {}),
        metadata=data.get("metadata", {}),
    )

    logger.info(
        "mapping_loaded",
        path=str(mapping_path),
        entries=len(mapping.entries),
    )
    return mapping
