"""Qualys option-profile-as-code: drift detection between git and the live console.

Source of truth is `config/profiles/*.yaml`. This tool fetches the live profiles via the
API, reduces both sides to a canonical comparable shape, and reports drift. Runs in CI on
every PR so the console can never silently diverge from version control.

Run:
    python -m qualys_vm.orchestration.profiles --check      # exit 1 on drift
    python -m qualys_vm.orchestration.profiles --apply      # show intended writes (stub)
"""

from __future__ import annotations

import argparse
import glob
import sys
from pathlib import Path

import yaml

from qualys_vm import config
from qualys_vm.client import QualysClient

# The subset of settings we hold under version control and enforce. Extend as needed;
# the field mapping between our YAML schema and Qualys's export XML is environment-specific.
TRACKED = ("name", "performance", "tcp_ports", "udp_ports", "authentication", "vuln_detection")


def _canonical_desired(doc: dict) -> dict:
    scan = doc.get("scan", {})
    return {
        "name": doc.get("name", ""),
        "performance": scan.get("performance", ""),
        "tcp_ports": (scan.get("ports", {}) or {}).get("tcp", ""),
        "udp_ports": (scan.get("ports", {}) or {}).get("udp", ""),
        "authentication": sorted(scan.get("authentication", []) or []),
        "vuln_detection": scan.get("vulnerability_detection", ""),
    }


def _canonical_live(flat: dict) -> dict:
    """Best-effort reduction of a flattened live profile to the tracked shape."""
    def find(substr: str) -> str:
        for k, v in flat.items():
            if substr in k:
                return v
        return ""
    auth = [a for a in ("windows", "unix", "ssh") if any(a in k for k in flat)]
    return {
        "name": find("group_name") or find("title") or find("name"),
        "performance": find("performance") or find("overall_performance"),
        "tcp_ports": find("tcp"),
        "udp_ports": find("udp"),
        "authentication": sorted(auth),
        "vuln_detection": find("vulnerability_detection") or find("scan_dead"),
    }


def load_desired(profile_dir: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for path in glob.glob(str(Path(profile_dir) / "*.yaml")):
        doc = yaml.safe_load(Path(path).read_text())
        canon = _canonical_desired(doc)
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
    parser = argparse.ArgumentParser(description="Qualys profile-as-code drift check")
    parser.add_argument("--config", default="config/config.yaml")
    parser.add_argument("--profiles", default="config/profiles")
    parser.add_argument("--apply", action="store_true", help="show intended writes (stub)")
    args = parser.parse_args(argv)

    cfg = config.load(args.config)
    client = QualysClient(cfg.base_url, cfg.username, cfg.password)
    desired = load_desired(args.profiles)
    # Reduce each live profile to the tracked shape, keyed by its resolved name.
    live: dict[str, dict] = {}
    for raw in client.export_option_profiles():
        canon = _canonical_live(raw)
        live[canon["name"]] = canon

    drift = diff(desired, live)
    if not drift:
        print(f"OK — {len(desired)} profile(s) in sync with the console")
        return 0

    print("DRIFT DETECTED:")
    for line in drift:
        print(f"  {line}")
    if args.apply:
        # Real apply = POST .../option_profile/vm/ (action=import) with the profile XML.
        print("\n--apply: would reconcile the console to git via option_profile import.")
        print("         (wire to POST /api/2.0/fo/subscription/option_profile/vm/ action=import)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
