"""Configuration loader and schema validation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

REQUIRED_TOP_KEYS = (
    "metadata",
    "http",
    "outputs",
    "sources",
    "critical_safe_domains",
    "ddg",
    "privacy_badger",
    "ghostery",
    "disconnect",
    "validation",
)


def load_config(config_path: Path) -> dict[str, Any]:
    """Load and validate config.yml."""
    if not config_path.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    with config_path.open("r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)

    if not isinstance(cfg, dict):
        raise ValueError("config.yml must contain a YAML mapping at top level.")

    missing = [k for k in REQUIRED_TOP_KEYS if k not in cfg]
    if missing:
        raise ValueError(f"config.yml is missing required top-level keys: {missing}")

    return cfg
