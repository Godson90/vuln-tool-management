"""CLI: validate scan reachability from scanner vantage points to required targets.

Loads a vantages+targets definition (config), probes each in-scope pair, prints the matrix,
and exits non-zero if any expectation is violated so CI / alerting can catch a new firewall
rule or segmentation change before it silently drops scan coverage.

Transports (where the probe runs FROM):
    --transport local   probe from this host (default; simple, but not the scanner's view)
    --transport agent   call the probe_agent deployed on each vantage (needs agent_url)
    --transport ssh     SSH into each vantage and probe from there (needs ssh_host)

Run:
    python check_reachability.py --config reachability.yaml
    python check_reachability.py --config reachability.yaml --transport agent --agent-token "$PROBE_AGENT_TOKEN"
    python check_reachability.py --config reachability.yaml --transport ssh
"""

from __future__ import annotations

import argparse
import os
import sys

import yaml

from matrix import build_matrix, gaps
from models import REACHABLE, Target, Vantage
from prober import local_prober_factory


def load_config(path: str) -> tuple[list[Vantage], list[Target]]:
    raw = yaml.safe_load(open(path))
    vantages = [Vantage(**v) for v in raw.get("vantages", [])]
    targets = [Target(**t) for t in raw.get("targets", [])]
    return vantages, targets


def emit_gaps(cells, targets, path: str) -> int:
    """Write reachability gaps as JSONL for routing to ServiceNow (remediation layer).

    Shared operational-gap shape: source, type, target, host, detail, severity.
    """
    import json

    host_of = {t.name: t.host for t in targets}
    records = []
    for c in cells:
        if c.status == "OK":
            continue
        # A segmentation break (unexpected exposure) is more urgent than a blind spot.
        severity = "critical" if c.status == "SEGMENTATION_VIOLATION" else "high"
        records.append({
            "source": "reachability", "type": c.status, "target": c.target,
            "host": host_of.get(c.target, ""),
            "detail": f"vantage={c.vantage} closed_ports={c.closed_ports}",
            "severity": severity,
        })
    with open(path, "w") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")
    return len(records)


def build_world(cells, vantages, targets) -> dict:
    """Generate the game-day coverage model from a live reachability matrix.

    For each target, record which vantages actually reach it right now. This replaces the
    hand-maintained world file so the game-day exercise always reflects reality.
    """
    reachable: dict[str, list] = {}
    for c in cells:
        if c.observed == REACHABLE:
            reachable.setdefault(c.target, []).append(c.vantage)
    return {
        "vantages": [v.name for v in vantages],
        "targets": [
            {"name": t.name, "host": t.host, "reachable_from": sorted(reachable.get(t.name, []))}
            for t in targets
        ],
    }


def emit_world(cells, vantages, targets, path: str) -> int:
    world = build_world(cells, vantages, targets)
    with open(path, "w") as fh:
        yaml.safe_dump(world, fh, sort_keys=False, default_flow_style=False)
    return len(world["targets"])


def _select_transport(args):
    if args.transport == "agent":
        from remote import agent_prober_factory
        return agent_prober_factory(args.agent_token, args.timeout)
    if args.transport == "ssh":
        from remote import ssh_prober_factory
        return ssh_prober_factory(args.timeout)
    return local_prober_factory(args.timeout)


def _render(cells) -> str:
    rows = [f"{'VANTAGE':<26} {'TARGET':<20} {'EXP':<9} {'OBS':<9} {'STATUS':<22} PORTS"]
    for c in cells:
        flag = "OK " if c.status == "OK" else "!! "
        ports = f"open={c.open_ports} closed={c.closed_ports}"
        rows.append(f"{c.vantage[:25]:<26} {c.target[:19]:<20} {c.expected:<9} {c.observed:<9} {flag}{c.status:<19} {ports}")
    return "\n".join(rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan reachability matrix")
    parser.add_argument("--config", default="reachability.yaml")
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--transport", choices=["local", "agent", "ssh"], default="local")
    parser.add_argument("--agent-token", default=os.getenv("PROBE_AGENT_TOKEN", ""))
    parser.add_argument("--emit-gaps", help="write gaps as JSONL for ServiceNow routing")
    parser.add_argument("--emit-world", help="write a game-day coverage model (YAML) from this run")
    args = parser.parse_args(argv)

    vantages, targets = load_config(args.config)
    prober_for = _select_transport(args)
    cells = build_matrix(vantages, targets, prober_for)
    print(_render(cells))

    if args.emit_gaps:
        n = emit_gaps(cells, targets, args.emit_gaps)
        print(f"\nwrote {n} gap record(s) -> {args.emit_gaps}")

    if args.emit_world:
        n = emit_world(cells, vantages, targets, args.emit_world)
        print(f"wrote game-day coverage model ({n} targets) -> {args.emit_world}")

    problems = gaps(cells)
    print(f"\n{len(cells) - len(problems)}/{len(cells)} reachability expectations met")
    if problems:
        print("\nREACHABILITY GAPS:")
        for c in problems:
            print(f"  {c.status}: {c.vantage} -> {c.target} (closed_ports={c.closed_ports})")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
