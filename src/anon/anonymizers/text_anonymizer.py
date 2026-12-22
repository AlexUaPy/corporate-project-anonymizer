"""
Core anonymizer: generates deterministic, type-preserving replacements.

All replacements are semantically meaningful to LLMs while hiding
actual corporate values. Same input always produces same output.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse, urlunparse

from anon.domain.models import (
    AnonymizationEntry,
    DetectionMatch,
    MappingDatabase,
    SensitivityCategory,
)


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
        if counter >= 1 << 24:
            raise ValueError("IPv4 replacement space exhausted")
        return f"10.{counter >> 16}.{(counter >> 8) & 255}.{counter & 255}{port}"

    if category == SensitivityCategory.TICKET:
        # Preserve ticket prefix shape
        m = re.match(r"([A-Z]{2,10})-(\d+)", original)
        if m:
            return f"PROJ-{counter}"
        return f"TICKET-{counter}"

    if category == SensitivityCategory.SSH_KEY:
        return f"ssh_key_{counter:03d}"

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


def spans(content: str, matches: list[DetectionMatch]) -> list[DetectionMatch]:
    """Merge crossing spans. Nested hits belong to the outermost match."""
    selected: list[DetectionMatch] = []
    for m in sorted(matches, key=lambda x: (x.start, -x.end, -x.confidence, x.category.value)):
        if not (0 <= m.start < m.end <= len(content)) or content[m.start:m.end] != m.original:
            raise ValueError("Detector returned inconsistent offsets")
        if not selected or m.start >= selected[-1].end:
            selected.append(m)
        elif m.end > selected[-1].end:
            start = selected[-1].start
            selected[-1] = DetectionMatch(
                original=content[start:m.end], start=start, end=m.end,
                category=SensitivityCategory.CUSTOM,
            )
    return selected


# Reserve the identifying stem even if a literal occurs in a different file.
_STEMS = re.compile(
    r"(?:company_|host_|user_|secret_|api_key_|jwt_token_|ssh_key_|db_|infra_|"
    r"custom_|value_|PROJ-|TICKET-)[0-9]+|10\.[0-9]+\.[0-9]+\.[0-9]+"
)


class MappingPlan:
    def __init__(self) -> None:
        self.reserved: set[str] = set()
        self.values: dict[str, SensitivityCategory] = {}

    def observe(self, text: str, selected: list[DetectionMatch]) -> None:
        for stem in _STEMS.findall(text):
            # Also reserve prefixes: PROJ-1 would otherwise rewrite PROJ-123.
            for size in range(1, min(len(stem), 32) + 1):
                if stem[size - 1].isdigit():
                    self.reserved.add(stem[:size])
        for match in selected:
            self.values.setdefault(match.original, match.category)

    def allocate(self, mapping: MappingDatabase) -> None:
        used = set(mapping.to_simple_dict().values())
        for original, category in self.values.items():
            if original in mapping.entries:
                continue
            while True:
                counter = mapping.next_counter(category)
                token = _make_replacement(original, category, counter)
                stem = _STEMS.search(token)
                if token not in used and token != original and (
                    stem is None or stem.group() not in self.reserved
                ):
                    break
            mapping.add_entry(AnonymizationEntry(
                original=original, anonymized=token, category=category, counter=counter,
            ))
            used.add(token)


class TextRestorer:
    """One substitution pass, never reprocess restored values."""
    def __init__(self, mapping: MappingDatabase | None = None) -> None:
        self._mapping = mapping
        self._reverse: dict[str, str] = {}
        self._pattern: re.Pattern[str] | None = None
        if mapping is not None:
            for entry in mapping.entries.values():
                if not entry.anonymized or entry.anonymized in self._reverse:
                    raise ValueError("Empty or ambiguous replacement")
                self._reverse[entry.anonymized] = entry.original
            if self._reverse:
                tokens = sorted(self._reverse, key=len, reverse=True)
                self._pattern = re.compile("|".join(map(re.escape, tokens)))

    def restore(self, content: str, mapping: MappingDatabase) -> str:
        if mapping is not self._mapping:
            return TextRestorer(mapping).restore(content, mapping)
        if self._pattern is None:
            return content
        return self._pattern.sub(lambda match: self._reverse[match.group()], content)


class TextAnonymizer:
    def __init__(self, planned: MappingDatabase | None = None) -> None:
        self._planned = planned
        self._inverse = TextRestorer(planned)

    def anonymize(
        self, content: str, matches: list[DetectionMatch], mapping: MappingDatabase,
    ) -> tuple[str, int]:
        selected = spans(content, matches)
        if self._planned is None:
            plan = MappingPlan()
            plan.observe(content, selected)
            plan.allocate(mapping)
        elif mapping is not self._planned:
            raise ValueError("Unexpected mapping")
        chunks: list[str] = []
        cursor = 0
        for match in selected:
            token = mapping.get_anonymized(match.original)
            if not token:
                raise ValueError("Detected value missing from frozen plan")
            chunks.extend((content[cursor:match.start], token))
            cursor = match.end
        chunks.append(content[cursor:])
        result = "".join(chunks)
        if self._inverse.restore(result, mapping) != content:
            raise ValueError("Ambiguous substitution: round-trip failed")
        return result, len(selected)
