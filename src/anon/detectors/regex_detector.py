"""
Regex-based detector for sensitive corporate information.

Contains an extensive registry of patterns covering emails, IPs, URLs,
secrets, API keys, Kubernetes namespaces, database names, and more.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from anon.detectors.context import technical
from typing import Callable

from anon.domain.models import DetectionMatch, SensitivityCategory
from anon.utils.logging import get_logger

logger = get_logger(__name__)


@dataclass
class RegexPattern:
    """A single compiled regex pattern with metadata."""

    name: str
    pattern: re.Pattern[str]
    category: SensitivityCategory
    group: int = 1  # Which capture group contains the sensitive value
    validator: Callable[[str], bool] | None = None  # Optional extra validation


def _build_patterns() -> list[RegexPattern]:
    """Build and compile all detection patterns."""
    raw: list[tuple[str, str, SensitivityCategory, int]] = [
        # ── Emails ────────────────────────────────────────────────────────────
        (
            "email",
            r"\b([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})\b",
            SensitivityCategory.EMAIL,
            1,
        ),
        # ── Internal URLs ─────────────────────────────────────────────────────
        (
            "url_with_auth",
            r"(https?://[a-zA-Z0-9._\-]+:[a-zA-Z0-9._\-]+@[a-zA-Z0-9._\-/:#?=&%+]+)",
            SensitivityCategory.URL,
            1,
        ),
        (
            "ipv4_url",
            r"(https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:[/?#][a-zA-Z0-9._\-/:#?=&%+]*)?)(?![\w.:-])",
            SensitivityCategory.URL,
            1,
        ),
        (
            "internal_url",
            r"(https?://(?:[a-zA-Z0-9.\-]+\.(?:local|internal|corp|intranet|lan|dev|staging|prod))[/a-zA-Z0-9._\-:#?=&%+]*)",
            SensitivityCategory.URL,
            1,
        ),
        (
            "jira_url",
            r"(https?://[a-zA-Z0-9.\-]+/(?:browse|jira)/[A-Z]+-\d+)",
            SensitivityCategory.TICKET,
            1,
        ),
        (
            "gitlab_mr_url",
            r"(https?://[a-zA-Z0-9.\-]+/[a-zA-Z0-9.\-/]+/-/(?:merge_requests|issues)/\d+)",
            SensitivityCategory.URL,
            1,
        ),
        # ── Ticket IDs ────────────────────────────────────────────────────────
        (
            "jira_ticket",
            r"\b([A-Z]{2,10}-\d{1,6})\b",
            SensitivityCategory.TICKET,
            1,
        ),
        # ── Internal domains ──────────────────────────────────────────────────
        (
            "internal_domain",
            r"\b([a-zA-Z0-9.\-]+\.(?:local|internal|corp|intranet|lan))\b",
            SensitivityCategory.DOMAIN,
            1,
        ),
        # ── IPv4 addresses ────────────────────────────────────────────────────
        (
            "ipv4_private",
            r"\b((?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?::\d{1,5})?)\b",
            SensitivityCategory.IP_ADDRESS,
            1,
        ),
        (
            "ipv4_generic",
            r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d{1,5})?)\b",
            SensitivityCategory.IP_ADDRESS,
            1,
        ),
        # ── Secrets in config files ───────────────────────────────────────────
        (
            "env_secret",
            r"""(?i)(?:password|passwd|secret|token|api[_\-]?key|auth[_\-]?token|access[_\-]?key|private[_\-]?key|client[_\-]?secret)\s*[:=]\s*['"]?([^\s'"#\n]{8,})['"]?""",
            SensitivityCategory.SECRET,
            1,
        ),
        (
            "dotenv_assignment",
            r"""^([A-Z][A-Z0-9_]*)=(['"]?)([^\s'"#\n]{8,})\2\s*$""",
            SensitivityCategory.SECRET,
            3,  # group 3 is the value
        ),
        # ── API Keys by prefix ────────────────────────────────────────────────
        (
            "stripe_key",
            r"\b(sk_(?:live|test)_[A-Za-z0-9]{20,})\b",
            SensitivityCategory.API_KEY,
            1,
        ),
        (
            "github_token",
            r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b",
            SensitivityCategory.API_KEY,
            1,
        ),
        (
            "aws_key_id",
            r"\b(AKIA[0-9A-Z]{16})\b",
            SensitivityCategory.API_KEY,
            1,
        ),
        (
            "aws_secret",
            r"""(?i)aws.{0,20}(?:secret|key)\s*[:=]\s*['""]?([A-Za-z0-9/+=]{40})['""]?""",
            SensitivityCategory.API_KEY,
            1,
        ),
        (
            "google_api_key",
            r"\b(AIza[0-9A-Za-z_\-]{35})\b",
            SensitivityCategory.API_KEY,
            1,
        ),
        (
            "slack_token",
            r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b",
            SensitivityCategory.API_KEY,
            1,
        ),
        (
            "bearer_token",
            r"(?i)Bearer\s+([A-Za-z0-9\-._~+/]+=*)",
            SensitivityCategory.API_KEY,
            1,
        ),
        # ── JWTs ──────────────────────────────────────────────────────────────
        (
            "jwt",
            r"\b(ey[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b",
            SensitivityCategory.JWT,
            1,
        ),
        # ── SSH Keys ──────────────────────────────────────────────────────────
        (
            "ssh_private_key",
            r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)",
            SensitivityCategory.SSH_KEY,
            1,
        ),
        # ── Database connection strings ───────────────────────────────────────
        (
            "db_connection_string",
            r"((?:postgresql|postgres|mysql|mongodb|redis|amqp|jdbc:[a-z]+)://[^\s'\"]{10,})",
            SensitivityCategory.DATABASE,
            1,
        ),
        (
            "db_name_assignment",
            r"""(?i)(?:database|db_name|dbname)\s*[:=]\s*['"]?([a-zA-Z][a-zA-Z0-9_\-]{2,})['"]?""",
            SensitivityCategory.DATABASE,
            1,
        ),
        # ── Kubernetes namespaces ─────────────────────────────────────────────
        (
            "k8s_namespace",
            r"(?i)namespace[:\s]+([a-z][a-z0-9\-]{2,})",
            SensitivityCategory.INFRASTRUCTURE,
            1,
        ),
        # ── Slack username ────────────────────────────────────────────────────
        (
            "slack_mention",
            r"(?:^|[\s,])@([a-zA-Z][a-zA-Z0-9._\-]{1,20})\b",
            SensitivityCategory.USERNAME,
            1,
        ),
        # ── LDAP / AD accounts ────────────────────────────────────────────────
        (
            "ldap_dn",
            r"(?i)((?:cn|uid|ou|dc)=[a-zA-Z0-9.\-_]+(?:,(?:cn|uid|ou|dc)=[a-zA-Z0-9.\-_]+)+)",
            SensitivityCategory.USERNAME,
            1,
        ),
        # ── S3 / storage buckets ──────────────────────────────────────────────
        (
            "s3_bucket",
            r"s3://([a-z0-9][a-z0-9.\-]{2,})",
            SensitivityCategory.INFRASTRUCTURE,
            1,
        ),
        (
            "bucket_name",
            r"""(?i)bucket[_\-]?name\s*[:=]\s*['"]?([a-zA-Z0-9][a-zA-Z0-9.\-]{2,})['"]?""",
            SensitivityCategory.INFRASTRUCTURE,
            1,
        ),
        # ── Queue names ───────────────────────────────────────────────────────
        (
            "queue_name",
            r"""(?i)queue[_\-]?(?:name|url)\s*[:=]\s*['"]?([a-zA-Z][a-zA-Z0-9_\-]{3,})['"]?""",
            SensitivityCategory.INFRASTRUCTURE,
            1,
        ),
    ]

    patterns: list[RegexPattern] = []
    for name, pattern_str, category, group in raw:
        try:
            compiled = re.compile(pattern_str, re.MULTILINE)
            patterns.append(RegexPattern(name=name, pattern=compiled, category=category, group=group))
        except re.error as e:
            logger.warning("pattern_compile_error", pattern_name=name, error=str(e))

    return patterns


# Module-level compiled patterns (compiled once at import time)
_PATTERNS: list[RegexPattern] = _build_patterns()

# Values that are clearly not sensitive (allow-list)
_BENIGN_VALUES: frozenset[str] = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "255.255.255.255",
        "example.com",
        "example.org",
        "example.net",
        "test.com",
        "your-domain.com",
        "your_domain.com",
        "yourdomain.com",
        "user@example.com",
        "admin@example.com",
        "no-reply@example.com",
    }
)

# Minimum lengths for values by category
_MIN_LENGTHS: dict[SensitivityCategory, int] = {
    SensitivityCategory.EMAIL: 6,
    SensitivityCategory.IP_ADDRESS: 7,
    SensitivityCategory.SECRET: 8,
    SensitivityCategory.API_KEY: 16,
    SensitivityCategory.JWT: 40,
    SensitivityCategory.DOMAIN: 5,
    SensitivityCategory.URL: 10,
    SensitivityCategory.TICKET: 4,
    SensitivityCategory.USERNAME: 2,
    SensitivityCategory.DATABASE: 3,
    SensitivityCategory.INFRASTRUCTURE: 3,
    SensitivityCategory.SSH_KEY: 10,
}


class RegexDetector:
    """
    Detects sensitive values using an extensive regex registry.

    Implements the Detector protocol.
    """

    name = "regex"

    def __init__(
        self,
        extra_patterns: list[RegexPattern] | None = None,
        preserve_values: list[str] | None = None,
    ) -> None:
        self._patterns = list(_PATTERNS)
        if extra_patterns:
            self._patterns.extend(extra_patterns)
        self._preserve: set[str] = set(preserve_values or [])

    def detect(self, content: str, file_path: Path) -> list[DetectionMatch]:
        """Run all patterns against content and return matches."""
        matches: list[DetectionMatch] = []
        seen_spans: set[tuple[int, int]] = set()

        for rp in self._patterns:
            for m in rp.pattern.finditer(content):
                try:
                    value = m.group(rp.group)
                except IndexError:
                    continue

                if not value:
                    continue

                start = m.start(rp.group)
                end = m.end(rp.group)

                if technical(rp.name, content, file_path, start, end):
                    continue

                # Deduplicate overlapping spans
                span = (start, end)
                if span in seen_spans:
                    continue

                # Skip benign / preserved values
                if value.lower() in _BENIGN_VALUES or value in self._preserve:
                    continue

                # Minimum length check
                min_len = _MIN_LENGTHS.get(rp.category, 2)
                if len(value) < min_len:
                    continue

                seen_spans.add(span)
                context_start = max(0, start - 40)
                context_end = min(len(content), end + 40)
                context = content[context_start:context_end]

                matches.append(
                    DetectionMatch(
                        original=value,
                        category=rp.category,
                        start=start,
                        end=end,
                        context=context,
                        confidence=1.0,
                        detector_name=f"regex:{rp.name}",
                    )
                )

        return matches
