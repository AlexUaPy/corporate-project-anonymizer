"""
Loads and validates rules configuration from YAML files.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from anon.rules.config import RulesConfig
from anon.utils.logging import get_logger

logger = get_logger(__name__)


class UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        if not isinstance(node, yaml.MappingNode):
            raise yaml.YAMLError("Invalid mapping")
        self.flatten_mapping(node)
        seen = set()
        for key, _ in node.value:
            name = self.construct_object(key, deep=deep)
            if not isinstance(name, str) or name in seen:
                raise yaml.YAMLError("Duplicate or non-text key")
            seen.add(name)
        return super().construct_mapping(node, deep=deep)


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
        raw = yaml.load(config_path.read_text(encoding="utf-8"), Loader=UniqueLoader)
    except yaml.YAMLError as e:
        raise ValueError("Invalid YAML or duplicate rule key") from None

    if raw is None:
        raise ValueError("Empty rules file")

    try:
        config = RulesConfig.model_validate(raw)
    except Exception as e:
        raise ValueError("Invalid rules. Check field names, values and regex syntax.") from None

    logger.info(
        "rules_loaded",
        path=str(config_path),
        usernames=len(config.usernames),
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
    try:
        load_rules(config_path)
    except ValueError as exc:
        return [str(exc)]
    return []
