"""
Loads and validates rules configuration from YAML files.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from anon.rules.config import RulesConfig
from anon.utils.logging import get_logger

logger = get_logger(__name__)


def load_rules(config_path: Path) -> RulesConfig:
    """
    Load rules configuration from a YAML file.

    Args:
        config_path: Path to the YAML rules file.

    Returns:
        Parsed RulesConfig.

    Raises:
        ValueError: If the file is malformed or missing required fields.
    """
    if not config_path.exists():
        raise ValueError(f"Config file not found: {config_path}")

    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise ValueError(f"Invalid YAML in config file: {e}") from e

    if raw is None:
        logger.warning("config_file_empty", path=str(config_path))
        return RulesConfig.empty()

    try:
        config = RulesConfig.model_validate(raw)
    except Exception as e:
        raise ValueError(f"Invalid config structure: {e}") from e

    logger.info(
        "rules_loaded",
        path=str(config_path),
        company_names=len(config.company_names),
        domains=len(config.domains),
        custom_regex=len(config.custom_regex),
    )
    return config


def validate_rules(config_path: Path) -> list[str]:
    """
    Validate a rules config file and return list of issues found.

    Returns:
        List of validation error messages. Empty means valid.
    """
    issues: list[str] = []

    try:
        config = load_rules(config_path)
    except ValueError as e:
        return [str(e)]

    import re

    for rule in config.custom_regex:
        try:
            re.compile(rule.pattern)
        except re.error as e:
            issues.append(f"Invalid regex pattern '{rule.pattern}': {e}")

    return issues
