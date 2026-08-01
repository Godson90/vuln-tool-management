"""Run a coverage exercise (game-day) and report scanner-outage resilience.

Simulates single-scanner outages against a coverage model and fails if any in-scope target
would lose all scan coverage. Emits an operational-gaps JSONL (same shape the reachability
layer emits) so blind spots can be routed to ServiceNow via remediation/route_reachability.py.

Run:
    python run_gameday.py --world world.yaml
    python run_gameday.py --world world.yaml --emit-gaps coverage_gaps.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys

from scenarios import (
    all_single_outages,
    already_uncovered,
    load_world,
    single_points_of_failure,
)


def _gap(source, gtype, target, detail, severity):
    return {
        "source": source, "type": gtype, "target": target.name,
        "host": target.host, "detail": detail, "severity": severity,
    }


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scanner-outage coverage exercise")
    parser.add_argument("--world", required=True, help="coverage model YAML")
    parser.add_argument("--emit-gaps", help="write coverage-loss records as JSONL")
    args = parser.parse_args(argv)

    vantages, targets = load_world(args.world)
    gaps: list[dict] = []

    print(f"Game-day: {len(vantages)} vantages, {len(targets)} targets\n")

    live_blind = already_uncovered(targets)
    if live_blind:
        print("ALREADY UNCOVERED (live blind spots):")
        for t in live_blind:
            print(f"  !! {t.name} ({t.host}) — no vantage reaches it")
            gaps.append(_gap("gameday", "COVERAGE_LOSS", t, "no vantage currently reaches target", "critical"))

    spofs = single_points_of_failure(targets)
    if spofs:
        print("\nSINGLE POINTS OF FAILURE (one scanner outage removes coverage):")
        for t in spofs:
            only = t.reachable_from[0]
            print(f"  !  {t.name} ({t.host}) — only '{only}' covers it")

    print("\nSINGLE-OUTAGE SIMULATION:")
    outages = all_single_outages(vantages, targets)
    fail = False
    for v, lost in outages.items():
        if lost:
            fail = True
            names = ", ".join(t.name for t in lost)
            print(f"  !! outage '{v}' -> UNCOVERS: {names}")
            for t in lost:
                gaps.append(_gap("gameday", "COVERAGE_LOSS", t, f"uncovered if '{v}' is down", "high"))
        else:
            print(f"  OK outage '{v}' -> coverage holds")

    if args.emit_gaps and gaps:
        # De-dup so a target uncovered by multiple simulated outages emits once.
        seen, unique = set(), []
        for g in gaps:
            key = (g["type"], g["target"])
            if key not in seen:
                seen.add(key)
                unique.append(g)
        with open(args.emit_gaps, "w") as fh:
            for g in unique:
                fh.write(json.dumps(g) + "\n")
        print(f"\nwrote {len(unique)} coverage-gap record(s) -> {args.emit_gaps}")

    verdict = "FAIL" if (fail or live_blind) else "PASS"
    print(f"\nRESILIENCE: {verdict}")
    return 1 if verdict == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())
