"""
Shannon entropy utilities for high-entropy string detection (secrets/tokens).
"""

from __future__ import annotations

import math
import re
from collections import Counter


def shannon_entropy(data: str) -> float:
    """
    Calculate the Shannon entropy of a string.

    Higher entropy (>4.5) typically indicates random/encoded secrets.
    """
    if not data:
        return 0.0
    freq = Counter(data)
    length = len(data)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in freq.values()
        if count > 0
    )


# Characters commonly found in secrets/tokens/hashes
BASE64_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
HEX_CHARS = set("0123456789abcdefABCDEF")

# Minimum length for a token to be considered high-entropy
MIN_TOKEN_LENGTH = 20
# Entropy threshold above which we flag as potential secret
HIGH_ENTROPY_THRESHOLD = 4.5


def is_high_entropy_secret(value: str) -> bool:
    """
    Return True if the value looks like a high-entropy secret.

    Uses Shannon entropy + character set checks to distinguish
    random secrets from regular text.
    """
    if len(value) < MIN_TOKEN_LENGTH:
        return False

    entropy = shannon_entropy(value)
    if entropy < HIGH_ENTROPY_THRESHOLD:
        return False

    # Must be mostly base64 or hex chars (not natural language)
    char_set = set(value)
    base64_ratio = len(char_set & BASE64_CHARS) / len(char_set)
    hex_ratio = len(char_set & HEX_CHARS) / len(char_set)

    return base64_ratio > 0.8 or hex_ratio > 0.8


# Pre-compiled patterns for extracting candidate secrets from text
_CANDIDATE_PATTERN = re.compile(
    r"""
    (?:^|[\s=:'"`,])          # preceded by whitespace or assignment chars
    ([A-Za-z0-9+/=_\-]{20,})  # the candidate value (min 20 chars)
    (?:$|[\s'"`,])            # followed by whitespace or quote
    """,
    re.VERBOSE | re.MULTILINE,
)


def find_high_entropy_strings(content: str) -> list[tuple[str, int, int]]:
    """
    Find high-entropy strings in content.

    Returns list of (value, start_offset, end_offset).
    """
    results: list[tuple[str, int, int]] = []
    for match in _CANDIDATE_PATTERN.finditer(content):
        candidate = match.group(1)
        if is_high_entropy_secret(candidate):
            start = match.start(1)
            end = match.end(1)
            results.append((candidate, start, end))
    return results
