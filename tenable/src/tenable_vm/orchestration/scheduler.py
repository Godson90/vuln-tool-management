"""Region-aware Tenable scan orchestration.

Creates + launches scans per region from the policy-as-code definitions, only inside the
region's off-hours window (local time). Runs hourly from CI / Airflow; no-op outside the
window unless --force.

Run:
    python -m tenable_vm.orchestration.scheduler --policy basic_network --targets-from-config
"""

from __future__ import annotations

import argparse
from datetime import datetime, time
from zoneinfo import ZoneInfo

import yaml

from tenable_vm import config
from tenable_vm.client import TenableClient


def _in_window(now: datetime, window: str) -> bool:
    start_s, end_s = window.split("-")
    start, end = time.fromisoformat(start_s), time.fromisoformat(end_s)
    t = now.time()
    return (start <= t <= end) if start <= end else (t >= start or t <= end)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Tenable region-aware scan scheduler")
    parser.add_argument("--config", default="config/config.yaml")
    parser.add_argument("--policy", required=True, help="key under policies in config")
    parser.add_argument("--targets", default="", help="text targets; else per-region network tag")
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)

    cfg = config.load(args.config)
    raw = yaml.safe_load(open(args.config))
    policy_uuid = raw.get("policies", {}).get(args.policy)
    if not policy_uuid:
        parser.error(f"policy '{args.policy}' not found under policies in {args.config}")

    client = TenableClient(cfg.access_key, cfg.secret_key, cfg.base_url)
    launched = 0
    for region, meta in cfg.regions.items():
        now = datetime.now(ZoneInfo(meta["timezone"]))
        if not args.force and not _in_window(now, meta["scan_window"]):
            print(f"skip {region}: {now:%H:%M} {meta['timezone']} outside {meta['scan_window']}")
            continue
        name = f"{region}-{args.policy}-{now:%Y%m%d-%H%M}"
        targets = args.targets or f"tag:network={meta['network']}"
        scan_id = client.create_scan(name=name, policy_uuid=policy_uuid, targets=targets)
        uuid = client.launch_scan(scan_id)
        print(f"launched {region}: {name} (scan {scan_id}) -> {uuid}")
        launched += 1

    print(f"\n{launched}/{len(cfg.regions)} regional scans launched")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
