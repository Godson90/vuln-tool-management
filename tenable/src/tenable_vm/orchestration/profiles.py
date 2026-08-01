"""Tenable scan-policy-as-code: drift detection between git and Tenable.io.

Source of truth is `config/profiles/*.yaml`. Fetches live policies via the API, reduces
both sides to a canonical comparable shape, and reports drift. Runs in CI on every PR.

Run:
    python -m tenable_vm.orchestration.profiles --check      # exit 1 on drift
    python -m tenable_vm.orchestration.profiles --apply      # show intended writes (stub)
"""

from __future__ import annotations

import argparse
import glob
import sys
from pathlib import Path

import yaml

from tenable_vm import config
from tenable_vm.client import TenableClient

TRACKED = ("name", "template", "accuracy", "thoroughness", "authentication")


def _canonical_desired(doc: dict) -> dict:
    s = doc.get("settings", {})
    assess = s.get("assessment", {})
    return {
        "name": doc.get("name", ""),
        "template": doc.get("template", ""),
        "accuracy": assess.get("accuracy", ""),
        "thoroughness": assess.get("thoroughness", ""),
        "authentication": sorted(s.get("authentication", []) or []),
    }


def _canonical_live(policy_detail: dict) -> dict:
    settings = policy_detail.get("settings", {})
    creds = policy_detail.get("credentials", {}) or {}
    return {
        "name": settings.get("name", ""),
        "template": policy_detail.get("uuid", "") and settings.get("policy_template", ""),
        "accuracy": settings.get("accuracy", ""),
        "thoroughness": settings.get("thoroughness", ""),
        "authentication": sorted(creds.keys()),
    }


def load_desired(profile_dir: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for path in glob.glob(str(Path(profile_dir) / "*.yaml")):
        canon = _canonical_desired(yaml.safe_load(Path(path).read_text()))
        out[canon["name"]] = canon
    return out


def diff(desired: dict[str, dict], live: dict[str, dict]) -> list[str]:
    drift: list[str] = []
    for name, want in desired.items():
        have = live.get(name)
        if have is None:
            drift.append(f"[missing] '{name}' defined in git but not found live")
            continue
        for key in TRACKED:
            if want.get(key) != have.get(key):
                drift.append(f"[drift] '{name}'.{key}: git={want.get(key)!r} live={have.get(key)!r}")
    return drift


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Tenable policy-as-code drift check")
    parser.add_argument("--config", default="config/config.yaml")
    parser.add_argument("--profiles", default="config/profiles")
    parser.add_argument("--apply", action="store_true", help="show intended writes (stub)")
    args = parser.parse_args(argv)

    cfg = config.load(args.config)
    client = TenableClient(cfg.access_key, cfg.secret_key, cfg.base_url)
    desired = load_desired(args.profiles)

    live: dict[str, dict] = {}
    for p in client.list_policies():
        detail = client.get_policy(p["id"])
        canon = _canonical_live(detail)
        live[canon["name"]] = canon

    drift = diff(desired, live)
    if not drift:
        print(f"OK — {len(desired)} policy(ies) in sync with Tenable.io")
        return 0

    print("DRIFT DETECTED:")
    for line in drift:
        print(f"  {line}")
    if args.apply:
        print("\n--apply: would reconcile Tenable.io to git via POST/PUT /policies.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
