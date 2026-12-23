"""
Configuration models for custom rules and application settings.
"""

from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field, field_validator


class CustomRegexRule(BaseModel):
    """A single custom regex rule for detection."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    pattern: str = Field(description="Regex pattern to match")
    replace_template: str = Field(
        default="custom_{id}",
        description="Replacement template. Use {id} for the counter.",
    )
    description: str = Field(default="", description="Human-readable description")


    @field_validator("pattern")
    @classmethod
    def check_pattern(cls, pattern: str) -> str:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError("Invalid regex pattern") from exc
        return pattern


class RulesConfig(BaseModel):
    """
    User-provided configuration for custom anonymization rules.

    Loaded from a YAML file (--config flag).
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    company_names: list[str] = Field(
        default_factory=list,
        description="List of company names to anonymize",
    )
    domains: list[str] = Field(
        default_factory=list,
        description="Internal domain names to anonymize",
    )
    usernames: list[str] = Field(
        default_factory=list,
        description="Known usernames to anonymize",
    )
    custom_regex: list[CustomRegexRule] = Field(
        default_factory=list,
        description="Custom regex rules",
    )
    ignore_patterns: list[str] = Field(
        default_factory=list,
        description="Additional file/dir patterns to ignore",
    )
    preserve_values: list[str] = Field(
        default_factory=list,
        description="Values that must never be anonymized",
    )

    @field_validator("company_names", "domains", "usernames")
    @classmethod
    def nonblank(cls, items: list[str]) -> list[str]:
        if any(not item.strip() for item in items):
            raise ValueError("Blank corporate rule")
        return items

    @classmethod
    def empty(cls) -> "RulesConfig":
        """Return an empty config with no custom rules."""
        return cls()
