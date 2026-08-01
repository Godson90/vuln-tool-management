"""Tenable config loading: YAML for structure, env vars for secrets.

Secrets never live in YAML or git. In production they are injected from a secrets
manager (Vault / AWS Secrets Manager / Azure Key Vault). See .env.example.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass
class TenableConfig:
    base_url: str
    access_key: str
    secret_key: str
    regions: dict


def load(config_path: str | os.PathLike = "config/config.yaml") -> TenableConfig:
    raw = yaml.safe_load(Path(config_path).read_text()) if Path(config_path).exists() else {}
    return TenableConfig(
        base_url=os.getenv("TENABLE_BASE_URL", raw.get("base_url", "https://cloud.tenable.com")),
        access_key=os.environ["TENABLE_ACCESS_KEY"],
        secret_key=os.environ["TENABLE_SECRET_KEY"],
        regions=raw.get("regions", {}),
    )
