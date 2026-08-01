"""Route coverage / reachability gaps to ServiceNow as Incidents.

Consumes the operational-gap JSONL emitted by the reachability layer
(`check_reachability.py --emit-gaps`) and the game-day exercise
(`run_gameday.py --emit-gaps`). Both emit the same shape:

    { source, type, target, host, detail, severity }

A blind spot (MISSING_REACHABILITY / COVERAGE_LOSS) or a segmentation break
(SEGMENTATION_VIOLATION) is an operational issue, so it opens an **Incident** — not a
change request. Dry-run by default; --create actually opens incidents.

Run:
    python route_reachability.py gaps.jsonl coverage_gaps.jsonl --group NetworkSecurity
    python route_reachability.py gaps.jsonl --group NetworkSecurity --create
"""

from __future__ import annotations

import argparse
import json


def load_gaps(paths: list) -> list:
    out = []
    for p in paths:
        with open(p) as fh:
            out.extend(json.loads(line) for line in fh if line.strip())
    return out


def dedupe(gaps: list) -> list:
    seen, unique = set(), []
    for g in gaps:
        key = (g.get("type"), g.get("target"))
        if key not in seen:
            seen.add(key)
            unique.append(g)
    return unique


def short_description(g: dict) -> str:
    return f"[SCAN COVERAGE] {g['type']} — {g['target']} ({g.get('host','')})"


def description(g: dict) -> str:
    return (
        f"Scan coverage gap detected by {g['source']}.\n"
        f"Type: {g['type']}\nTarget: {g['target']} ({g.get('host','')})\n"
        f"Severity: {g.get('severity','high')}\nDetail: {g.get('detail','')}\n\n"
        f"Impact: assets behind this target may be unscanned (silent blind spot) or "
        f"unexpectedly exposed (segmentation break). Investigate scanner reachability / "
        f"firewall rules for the affected segment."
    )


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(description="Route reachability/coverage gaps to ServiceNow")
    parser.add_argument("inputs", nargs="+", help="gap JSONL files")
    parser.add_argument("--group", default="NetworkSecurity", help="assignment group")
    parser.add_argument("--create", action="store_true", help="actually open incidents (else dry run)")
    args = parser.parse_args(argv)

    gaps = dedupe(load_gaps(args.inputs))
    print(f"{len(gaps)} unique coverage gap(s) to route\n")

    client = None
    if args.create:
        from servicenow import ServiceNowClient
        client = ServiceNowClient.from_env()

    for g in gaps:
        if not args.create:
            print(f"[would open incident] sev={g.get('severity','high'):<8} {short_description(g)}")
            continue
        result = client.create_incident(
            short_description=short_description(g),
            description=description(g),
            assignment_group=args.group,
            severity=g.get("severity", "high"),
        )
        print(f"  opened {result['number']} for {g['target']} -> {result['url']}")

    if not args.create:
        print("\nDRY RUN — add --create to open these incidents. Set SNOW_INSTANCE/USER/PASSWORD first.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
