"""
Core anonymizer: generates deterministic, type-preserving replacements.

All replacements are semantically meaningful to LLMs while hiding
actual corporate values. Same input always produces same output.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse, urlunparse

from anon.domain.models import (
    AnonymizationEntry,
    DetectionMatch,
    MappingDatabase,
    SensitivityCategory,
)
from anon.utils.logging import get_logger

logger = get_logger(__name__)


# ── Replacement templates by category ────────────────────────────────────────

_TEMPLATES: dict[SensitivityCategory, str] = {
    SensitivityCategory.COMPANY_NAME: "company_{id:03d}",
    SensitivityCategory.DOMAIN: "host_{id:03d}",
    SensitivityCategory.URL: "https://host_{id:03d}.example.com",
    SensitivityCategory.EMAIL: "user_{id:03d}@example.com",
    SensitivityCategory.USERNAME: "user_{id:03d}",
    SensitivityCategory.IP_ADDRESS: "10.0.{id}.1",
    SensitivityCategory.SECRET: "secret_{id:03d}",
    SensitivityCategory.API_KEY: "api_key_{id:03d}",
    SensitivityCategory.JWT: "jwt_token_{id:03d}",
    SensitivityCategory.SSH_KEY: "-----BEGIN PRIVATE KEY-----",
    SensitivityCategory.DATABASE: "db_{id:03d}",
    SensitivityCategory.INFRASTRUCTURE: "infra_{id:03d}",
    SensitivityCategory.TICKET: "TICKET-{id}",
    SensitivityCategory.CUSTOM: "custom_{id:03d}",
}


def _make_replacement(
    original: str,
    category: SensitivityCategory,
    counter: int,
) -> str:
    """
    Generate a semantically appropriate replacement value.

    Preserves structural hints (e.g. keeps URL shape for URLs,
    keeps email shape for emails) so LLMs understand the context.
    """
    template = _TEMPLATES.get(category, "value_{id:03d}")

    if category == SensitivityCategory.URL:
        return _replace_url(original, counter)

    if category == SensitivityCategory.EMAIL:
        # Preserve the local-part structure hint
        return f"user_{counter:03d}@example.com"

    if category == SensitivityCategory.DOMAIN:
        # Preserve .local/.internal suffix if present
        suffix = ""
        for known_suffix in (".local", ".internal", ".corp", ".intranet", ".lan"):
            if original.lower().endswith(known_suffix):
                suffix = known_suffix
                break
        return f"host_{counter:03d}{suffix}"

    if category == SensitivityCategory.IP_ADDRESS:
        # Keep port if present
        port = ""
        if ":" in original:
            parts = original.rsplit(":", 1)
            if parts[1].isdigit():
                port = f":{parts[1]}"
        return f"10.0.{counter % 255}.1{port}"

    if category == SensitivityCategory.TICKET:
        # Preserve ticket prefix shape
        m = re.match(r"([A-Z]{2,10})-(\d+)", original)
        if m:
            return f"PROJ-{counter}"
        return f"TICKET-{counter}"

    if category == SensitivityCategory.SSH_KEY:
        return "-----BEGIN PRIVATE KEY-----\n[REDACTED]\n-----END PRIVATE KEY-----"

    return template.format(id=counter)


def _replace_url(original: str, counter: int) -> str:
    """
    Replace URL while preserving structural information.

    Keeps scheme (http/https), preserves port if present,
    replaces host with host_NNN.example.com, keeps path structure
    (replaces path segments with anonymized equivalents).
    """
    try:
        parsed = urlparse(original)
        new_netloc = f"host_{counter:03d}.example.com"
        if parsed.port:
            new_netloc = f"host_{counter:03d}.example.com:{parsed.port}"

        # Simplify path: keep depth but replace segments
        if parsed.path and parsed.path != "/":
            segments = [s for s in parsed.path.split("/") if s]
            new_segments = [f"path{i + 1}" for i in range(len(segments))]
            new_path = "/" + "/".join(new_segments)
        else:
            new_path = parsed.path

        new_query = "param=value" if parsed.query else ""
        new_url = urlunparse(
            (parsed.scheme or "https", new_netloc, new_path, "", new_query, "")
        )
        return new_url
    except Exception:
        return f"https://host_{counter:03d}.example.com"


class TextAnonymizer:
    """
    Replaces detected sensitive values in text content.

    Uses longest-match-first to handle overlapping detections,
    and is fully deterministic via the MappingDatabase counters.
    """

    def anonymize(
        self,
        content: str,
        matches: list[DetectionMatch],
        mapping: MappingDatabase,
    ) -> tuple[str, int]:
        """
        Replace all detected matches in content.

        Args:
            content: Original text content.
            matches: Detected sensitive matches.
            mapping: Mapping database (updated in-place).

        Returns:
            (anonymized_content, number_of_replacements)
        """
        if not matches:
            return content, 0

        # Deduplicate by original value - no need to process same value twice
        unique_values: dict[str, DetectionMatch] = {}
        for m in matches:
            if m.original not in unique_values:
                unique_values[m.original] = m

        # Build replacements dict: original -> anonymized
        replacements: dict[str, str] = {}
        for original, match in unique_values.items():
            existing = mapping.get_anonymized(original)
            if existing is not None:
                replacements[original] = existing
            else:
                counter = mapping.next_counter(match.category)
                anonymized = _make_replacement(original, match.category, counter)
                entry = AnonymizationEntry(
                    original=original,
                    anonymized=anonymized,
                    category=match.category,
                    counter=counter,
                )
                mapping.add_entry(entry)
                replacements[original] = anonymized
                logger.debug(
                    "new_mapping",
                    original=original[:40],
                    anonymized=anonymized,
                    category=match.category.value,
                )

        # Apply replacements: longest-first to avoid partial replacements
        result, count = _apply_replacements(content, replacements)
        return result, count


def _apply_replacements(content: str, replacements: dict[str, str]) -> tuple[str, int]:
    """
    Apply all replacements to content.

    Sorts by length descending to handle cases where one value is a
    substring of another (e.g. "api.company.local" before "company.local").
    """
    if not replacements:
        return content, 0

    count = 0
    # Sort longest-first for correct substring handling
    sorted_items = sorted(replacements.items(), key=lambda kv: len(kv[0]), reverse=True)

    for original, anonymized in sorted_items:
        if original in content:
            occurrences = content.count(original)
            content = content.replace(original, anonymized)
            count += occurrences

    return content, count


class TextRestorer:
    """
    Restores anonymized content to original values using mapping database.
    """

    def restore(self, content: str, mapping: MappingDatabase) -> str:
        """
        Replace all anonymized values with their originals.

        Uses reverse mapping (anonymized -> original).
        """
        if not mapping.entries:
            return content

        # Build reverse mapping
        reverse: dict[str, str] = {
            entry.anonymized: entry.original
            for entry in mapping.entries.values()
        }

        result, _ = _apply_replacements(content, reverse)
        return result
