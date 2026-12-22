"""
Domain models for the anonymization system.

This module defines the core domain entities used throughout the application.
All models use Pydantic v2 for validation and serialization.
"""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class SensitivityCategory(str, Enum):
    """Category of sensitive information detected."""

    COMPANY_NAME = "company_name"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    USERNAME = "username"
    IP_ADDRESS = "ip_address"
    SECRET = "secret"
    API_KEY = "api_key"
    JWT = "jwt"
    SSH_KEY = "ssh_key"
    DATABASE = "database"
    INFRASTRUCTURE = "infrastructure"
    TICKET = "ticket"
    CUSTOM = "custom"


class ProcessingMode(str, Enum):
    """How files are processed."""

    AUTOMATIC = "automatic"
    SAFE = "safe"
    INTERACTIVE = "interactive"


class DetectionMatch(BaseModel):
    """A single detected sensitive value in a file."""

    original: str = Field(description="The original sensitive value found")
    category: SensitivityCategory = Field(description="What kind of sensitive data this is")
    start: int = Field(description="Start offset in the content")
    end: int = Field(description="End offset in the content")
    context: str = Field(default="", description="Surrounding text for context")
    confidence: float = Field(default=1.0, ge=0.0, le=1.0, description="Detection confidence")
    detector_name: str = Field(default="", description="Which detector found this")


class AnonymizationEntry(BaseModel):
    """A mapping from original to anonymized value."""

    original: str = Field(description="Original sensitive value")
    anonymized: str = Field(description="Replacement anonymized value")
    category: SensitivityCategory = Field(description="Category of sensitive data")
    counter: int = Field(description="Numeric counter used in anonymized value")


class MappingDatabase(BaseModel):
    """Complete mapping database for a project anonymization session."""

    version: str = Field(default="1.0", description="Schema version")
    project_name: str = Field(default="", description="Name of anonymized project")
    entries: dict[str, AnonymizationEntry] = Field(
        default_factory=dict, description="original -> AnonymizationEntry"
    )
    counters: dict[str, int] = Field(
        default_factory=dict, description="category -> current counter"
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Extra metadata"
    )

    def get_anonymized(self, original: str) -> str | None:
        """Return anonymized value for original, or None if not found."""
        entry = self.entries.get(original)
        return entry.anonymized if entry else None

    def get_original(self, anonymized: str) -> str | None:
        """Return original value for anonymized value, or None if not found."""
        for entry in self.entries.values():
            if entry.anonymized == anonymized:
                return entry.original
        return None

    def next_counter(self, category: SensitivityCategory) -> int:
        """Return and increment the counter for a category."""
        key = category.value
        self.counters[key] = self.counters.get(key, 0) + 1
        return self.counters[key]

    def add_entry(self, entry: AnonymizationEntry) -> None:
        """Add a new mapping entry."""
        self.entries[entry.original] = entry

    def to_simple_dict(self) -> dict[str, str]:
        """Return a simplified {original: anonymized} dict for display."""
        return {orig: e.anonymized for orig, e in self.entries.items()}


class FileProcessingResult(BaseModel):
    """Result of processing a single file."""

    source_path: Path = Field(description="Original file path")
    dest_path: Path = Field(description="Destination file path")
    success: bool = Field(description="Whether processing succeeded")
    matches_found: int = Field(default=0, description="Number of sensitive values found")
    replacements_made: int = Field(default=0, description="Number of replacements made")
    skipped: bool = Field(default=False, description="Whether file was skipped")
    skip_reason: str = Field(default="", description="Why file was skipped")
    error: str = Field(default="", description="Error message if failed")

    model_config = {"arbitrary_types_allowed": True}


class ProjectProcessingResult(BaseModel):
    """Aggregate result for an entire project."""

    total_files: int = Field(default=0)
    processed_files: int = Field(default=0)
    skipped_files: int = Field(default=0)
    failed_files: int = Field(default=0)
    total_replacements: int = Field(default=0)
    mapping_path: Path | None = Field(default=None)
    file_results: list[FileProcessingResult] = Field(default_factory=list)

    model_config = {"arbitrary_types_allowed": True}


class ScanResult(BaseModel):
    """Result of scanning a project without anonymizing."""

    total_files: int = Field(default=0)
    unchecked_files: int = 0
    files_with_sensitive_data: int = Field(default=0)
    total_matches: int = Field(default=0)
    matches_by_category: dict[str, int] = Field(default_factory=dict)
    file_matches: dict[str, list[DetectionMatch]] = Field(default_factory=dict)

    model_config = {"arbitrary_types_allowed": True}
