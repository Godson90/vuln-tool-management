"""Qualys scanner-appliance health monitor.

Pulls the full appliance inventory, evaluates each against health rules (online, current
signatures), and emits a report. Runs on a schedule (cron / CI / Airflow) and exits
non-zero when any appliance is unhealthy so an alerting pipeline can page on-call.

Run:
    python -m qualys_vm.fleet.health_monitor --format table
    python -m qualys_vm.fleet.health_monitor --format json > qualys_fleet.json
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field

from qualys_vm import config
from qualys_vm.client import QualysClient


@dataclass
class ApplianceHealth:
    name: str
    region: str
    status: str
    healthy: bool
    reasons: list[str] = field(default_factory=list)


def evaluate(appliances: list[dict[str, str]]) -> list[ApplianceHealth]:
    out: list[ApplianceHealth] = []
    for a in appliances:
        reasons: list[str] = []
        status = a.get("status", "unknown").lower()
        if status not in {"online", "true", "1"}:
            reasons.append(f"status={status}")
        # Signature / software drift is an early warning for missed detections.
        if a.get("ml_version") and a.get("ml_latest") and a["ml_version"] != a["ml_latest"]:
            reasons.append(f"signature drift {a['ml_version']}->{a['ml_latest']}")
        out.append(
            ApplianceHealth(
                name=a.get("name", a.get("id", "?")),
                region=a.get("asset_group_title", "unassigned"),
                status=status,
                healthy=not reasons,
                reasons=reasons,
            )
        )
    return out


def _render_table(health: list[ApplianceHealth]) -> str:
    rows = [f"{'APPLIANCE':<30} {'REGION':<16} {'STATE':<12} DETAIL"]
    for h in sorted(health, key=lambda x: (x.healthy, x.name)):
        flag = "OK " if h.healthy else "!! "
        rows.append(f"{h.name[:29]:<30} {h.region[:15]:<16} {flag}{h.status:<8} {'; '.join(h.reasons)}")
    return "\n".join(rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Qualys scanner fleet health monitor")
    parser.add_argument("--config", default="config/config.yaml")
    parser.add_argument("--format", choices=["table", "json"], default="table")
    args = parser.parse_args(argv)

    cfg = config.load(args.config)
    client = QualysClient(cfg.base_url, cfg.username, cfg.password)
    health = evaluate(client.list_appliances())
    unhealthy = [h for h in health if not h.healthy]

    if args.format == "json":
        print(json.dumps([asdict(h) for h in health], indent=2))
    else:
        print(_render_table(health))
        print(f"\n{len(health) - len(unhealthy)}/{len(health)} appliances healthy")

    return 1 if unhealthy else 0


if __name__ == "__main__":
    sys.exit(main())
