"""Region-aware Qualys scan orchestration.

Launches VM scans per region against that region's asset group, but only inside the
region's configured off-hours scan window (local time). Intended to run hourly from CI /
Airflow; it is a no-op outside the window unless --force is passed.

Run:
    python -m qualys_vm.orchestration.scheduler --profile standard_vm
    python -m qualys_vm.orchestration.scheduler --profile pci_external --force
"""

from __future__ import annotations

import argparse
from datetime import datetime, time
from zoneinfo import ZoneInfo

import yaml

from qualys_vm import config
from qualys_vm.client import QualysClient


def _in_window(now: datetime, window: str) -> bool:
    """window is 'HH:MM-HH:MM' local; handles windows that cross midnight."""
    start_s, end_s = window.split("-")
    start = time.fromisoformat(start_s)
    end = time.fromisoformat(end_s)
    t = now.time()
    if start <= end:
        return start <= t <= end
    return t >= start or t <= end  # wraps past midnight


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Qualys region-aware scan scheduler")
    parser.add_argument("--config", default="config/config.yaml")
    parser.add_argument("--profile", required=True, help="key under option_profiles in config")
    parser.add_argument("--force", action="store_true", help="ignore scan windows")
    args = parser.parse_args(argv)

    cfg = config.load(args.config)
    # option_profiles isn't on the typed config; read it straight from the yaml.
    raw = yaml.safe_load(open(args.config))
    option_id = raw.get("option_profiles", {}).get(args.profile)
    if not option_id:
        parser.error(f"profile '{args.profile}' not found under option_profiles in {args.config}")

    client = QualysClient(cfg.base_url, cfg.username, cfg.password)
    launched = 0
    for region, meta in cfg.regions.items():
        now = datetime.now(ZoneInfo(meta["timezone"]))
        if not args.force and not _in_window(now, meta["scan_window"]):
            print(f"skip {region}: {now:%H:%M} {meta['timezone']} outside {meta['scan_window']}")
            continue
        title = f"{region}-{args.profile}-{now:%Y%m%d-%H%M}"
        ref = client.launch_scan(title, int(option_id), asset_groups=meta["asset_group"])
        print(f"launched {region}: {title} -> {ref}")
        launched += 1

    print(f"\n{launched}/{len(cfg.regions)} regional scans launched")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
