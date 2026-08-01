"""Qualys config loading: YAML for structure, env vars for secrets.

Secrets never live in YAML or git. In production they are injected from a secrets
manager (Vault / AWS Secrets Manager / Azure Key Vault). See .env.example.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass
class QualysConfig:
    base_url: str
    username: str
    password: str
    regions: dict  # {"apac": {...}, "emea": {...}, "namer": {...}}


def load(config_path: str | os.PathLike = "config/config.yaml") -> QualysConfig:
    raw = yaml.safe_load(Path(config_path).read_text()) if Path(config_path).exists() else {}
    return QualysConfig(
        base_url=os.getenv("QUALYS_BASE_URL", raw.get("base_url", "")),
        username=os.environ["QUALYS_USERNAME"],
        password=os.environ["QUALYS_PASSWORD"],
        regions=raw.get("regions", {}),
    )
