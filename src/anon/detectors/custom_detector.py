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
        for name in self._config.company_names:
            if not name.strip():
                continue
            escaped = re.escape(name)
            try:
                compiled = re.compile(rf"\b({escaped})\b", re.IGNORECASE)
                patterns.append((compiled, SensitivityCategory.COMPANY_NAME, f"company:{name}"))
            except re.error as e:
                logger.warning("custom_pattern_error", name=name, error=str(e))

        # Internal domains
        for domain in self._config.domains:
            if not domain.strip():
                continue
            escaped = re.escape(domain)
            try:
                compiled = re.compile(rf"\b({escaped}[a-zA-Z0-9._/\-]*)\b", re.IGNORECASE)
                patterns.append((compiled, SensitivityCategory.DOMAIN, f"domain:{domain}"))
            except re.error as e:
                logger.warning("custom_pattern_error", domain=domain, error=str(e))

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

                if not value or value in self._preserve:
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
