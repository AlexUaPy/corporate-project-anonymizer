"""
Custom rules detector driven by user-provided configuration.

Converts company names, domains, usernames, and custom regex rules
from the YAML config into detection patterns.
"""

from __future__ import annotations

import re
from pathlib import Path

from anon.domain.models import DetectionMatch, SensitivityCategory
from anon.rules.config import RulesConfig
from anon.utils.logging import get_logger

logger = get_logger(__name__)


# Match only at identifier transitions. Keep case checks outside IGNORECASE.
_LEFT = r"(?:(?<![^\W_])|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z]))"
_RIGHT = r"(?:(?![^\W_])|(?<=[a-z0-9])(?=[A-Z])|(?=[A-Z][a-z])|(?=\d))"
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_TLD = r"(?:com|org|net|io|dev|ai|co|app|cloud|tech|biz|ua|eu|uk|internal|local|corp)"
_TAIL = r"(?::\d{1,5})?(?:[/?#][a-z0-9._~/:#?=&%+@-]*)?"


def _company_body(name: str) -> str:
    if len(name) < 3 or not re.fullmatch(r"[a-zA-Z0-9]+(?:[ _-][a-zA-Z0-9]+)*", name):
        return ""
    words = re.split(r"[ _-]|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", name)
    body = r"[ _-]?".join(map(re.escape, words))
    return body


class CustomRulesDetector:
    """
    Detects sensitive values based on user-configured rules.

    Implements the Detector protocol.
    """

    name = "custom_rules"

    def __init__(self, config: RulesConfig, preserve_values: list[str] | None = None) -> None:
        self._config = config
        self._preserve: set[str] = set(preserve_values or [])
        self._compiled = self._compile_rules()

    def _compile_rules(
        self,
    ) -> list[tuple[re.Pattern[str], SensitivityCategory, str]]:
        """Compile all config rules into patterns."""
        patterns: list[tuple[re.Pattern[str], SensitivityCategory, str]] = []

        # Company names: word-boundary match, case-insensitive
        hosts = set()
        for name in self._config.company_names:
            name = name.strip()
            if not name:
                continue
            body = _company_body(name)
            identifier = rf"{_LEFT}(?i:{body}){_RIGHT}" if body else rf"\b(?i:{re.escape(name)})\b"
            if body and "[ _-]?" in body:
                dotted = body.replace("[ _-]?", r"\.")
                identifier += rf"|(?<![\w.])(?i:{dotted})(?![\w.])"
                compact = body.replace("[ _-]?", "")
                if len(compact) >= 8:
                    identifier += rf"|(?<=[a-z]){compact.lower()}(?=[a-z])"
            compiled = re.compile(f"({identifier})")
            patterns.append((compiled, SensitivityCategory.COMPANY_NAME, f"company:{name}"))
            if body:
                hosts.add(body.replace("[ _-]?", "-?") + rf"\.{_TLD}")

        hosts.update(re.escape(d.strip().strip(".")) for d in self._config.domains if d.strip(". "))
        for suffix in sorted(hosts):
            host = rf"(?:{_LABEL}\.)*{suffix}(?![\w-]|\.[\w-])"
            url = re.compile(rf"(\bhttps?://{host}{_TAIL})", re.I)
            domain = re.compile(rf"(?<![\w.@-])({host})", re.I)
            patterns.append((url, SensitivityCategory.URL, "corporate_url"))
            patterns.append((domain, SensitivityCategory.DOMAIN, "corporate_domain"))

        # Known usernames
        for username in self._config.usernames:
            if not username.strip():
                continue
            escaped = re.escape(username)
            try:
                compiled = re.compile(rf"\b({escaped})\b", re.IGNORECASE)
                patterns.append((compiled, SensitivityCategory.USERNAME, f"user:{username}"))
            except re.error as e:
                logger.warning("custom_pattern_error", username=username, error=str(e))

        # Fully custom regex rules
        for rule in self._config.custom_regex:
            try:
                compiled = re.compile(rule.pattern)
                patterns.append((compiled, SensitivityCategory.CUSTOM, f"custom:{rule.pattern[:30]}"))
            except re.error as e:
                logger.warning("custom_regex_error", pattern=rule.pattern, error=str(e))

        return patterns

    def detect(self, content: str, file_path: Path) -> list[DetectionMatch]:
        """Detect matches using all compiled custom rules."""
        if not self._compiled:
            return []

        matches: list[DetectionMatch] = []
        seen_spans: set[tuple[int, int]] = set()

        protected = []
        if self._preserve:
            tokens = r"""https?://[^\s"'<>()[\]]+|[\w-]+(?:\.[\w-]+)*"""
            for token in re.finditer(tokens, content):
                if token.group() in self._preserve:
                    protected.append(token.span())
        for pattern, category, detector_name in self._compiled:
            for m in pattern.finditer(content):
                # Try group 1 first, fall back to group 0
                try:
                    value = m.group(1)
                    start = m.start(1)
                    end = m.end(1)
                except IndexError:
                    value = m.group(0)
                    start = m.start(0)
                    end = m.end(0)

                if detector_name == "corporate_domain" and file_path.suffix.lower() in {".java", ".scala"}:
                    # A package ending in .dev or .io is not a DNS host.
                    line = content[content.rfind("\n", 0, start) + 1:start]
                    if re.search(r"(?:^|[;{}])\s*(?:package|import)\s+(?:static\s+)?$", line):
                        continue
                if not value or value in self._preserve:
                    continue

                if detector_name == "corporate_url":
                    value = value.rstrip(".,")
                    end = start + len(value)
                    if value in self._preserve:
                        continue
                if any(a <= start and end <= b for a, b in protected):
                    continue
                span = (start, end)
                if span in seen_spans:
                    continue
                seen_spans.add(span)

                context_start = max(0, start - 40)
                context_end = min(len(content), end + 40)

                matches.append(
                    DetectionMatch(
                        original=value,
                        category=category,
                        start=start,
                        end=end,
                        context=content[context_start:context_end],
                        confidence=1.0,
                        detector_name=detector_name,
                    )
                )

        return matches
