"""Tenable scanner-fleet health monitor.

Pulls scanners (and, optionally, their linked agents), evaluates health, and emits a
report. Runs on a schedule and exits non-zero when any scanner is unhealthy so alerting
can page on-call.

Run:
    python -m tenable_vm.fleet.health_monitor --format table
    python -m tenable_vm.fleet.health_monitor --format json > tenable_fleet.json
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field

from tenable_vm import config
from tenable_vm.client import TenableClient


@dataclass
class ScannerHealth:
    name: str
    region: str
    status: str
    healthy: bool
    reasons: list[str] = field(default_factory=list)


def evaluate(scanners: list[dict]) -> list[ScannerHealth]:
    out: list[ScannerHealth] = []
    for s in scanners:
        reasons: list[str] = []
        status = str(s.get("status", "unknown")).lower()
        if status != "on":
            reasons.append(f"status={status}")
        if s.get("license", {}).get("expiration_date", 1) == 0:
            reasons.append("license expired")
        out.append(
            ScannerHealth(
                name=s.get("name", str(s.get("id", "?"))),
                region=s.get("network_name", "default"),
                status=status,
                healthy=not reasons,
                reasons=reasons,
            )
        )
    return out


def _render_table(health: list[ScannerHealth]) -> str:
    rows = [f"{'SCANNER':<30} {'NETWORK':<16} {'STATE':<12} DETAIL"]
    for h in sorted(health, key=lambda x: (x.healthy, x.name)):
        flag = "OK " if h.healthy else "!! "
        rows.append(f"{h.name[:29]:<30} {h.region[:15]:<16} {flag}{h.status:<8} {'; '.join(h.reasons)}")
    return "\n".join(rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Tenable scanner fleet health monitor")
    parser.add_argument("--config", default="config/config.yaml")
    parser.add_argument("--format", choices=["table", "json"], default="table")
    args = parser.parse_args(argv)

    cfg = config.load(args.config)
    client = TenableClient(cfg.access_key, cfg.secret_key, cfg.base_url)
    health = evaluate(client.list_scanners())
    unhealthy = [h for h in health if not h.healthy]

    if args.format == "json":
        print(json.dumps([asdict(h) for h in health], indent=2))
    else:
        print(_render_table(health))
        print(f"\n{len(health) - len(unhealthy)}/{len(health)} scanners healthy")

    return 1 if unhealthy else 0


if __name__ == "__main__":
    sys.exit(main())
