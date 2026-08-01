"""Build remediation projects from triaged candidates and route them.

Consumes the remediation-candidate JSONL emitted by the Qualys and Tenable triage modules,
groups them into per-owner remediation projects, and routes each project one of two ways:

  --assign-group   annotate each project with its owner assignment group (writes projects.json)
  --servicenow     create a ServiceNow Change Request (CM) per project

ServiceNow creation is an outward-facing action, so it is a DRY RUN by default — it prints
the exact change payloads. Add --create to actually open the changes.

Run:
    python build_projects.py ../qualys/qualys_candidates.jsonl ../tenable/tenable_candidates.jsonl
    python build_projects.py *.jsonl --servicenow            # dry run: show CM payloads
    python build_projects.py *.jsonl --servicenow --create   # actually open changes
"""

from __future__ import annotations

import argparse
import json

from models import build_projects, load_candidates


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build + route remediation projects")
    parser.add_argument("inputs", nargs="+", help="candidate JSONL files (qualys + tenable)")
    parser.add_argument("--out", default="projects.json")
    parser.add_argument("--assign-group", action="store_true", help="route by owner assignment group")
    parser.add_argument("--servicenow", action="store_true", help="create ServiceNow change requests")
    parser.add_argument("--create", action="store_true", help="actually call ServiceNow (else dry run)")
    args = parser.parse_args(argv)

    candidates = load_candidates(args.inputs)
    projects = build_projects(candidates)

    print(f"{len(candidates)} candidates -> {len(projects)} remediation project(s)\n")
    for p in projects:
        print(f"  {p.priority} [{p.change_type:<9}] {p.owner_group:<18} "
              f"assets={p.asset_count:<3} cves={p.cve_count:<3} risk={p.max_risk:<3} "
              f"src={'+'.join(p.sources)}")

    # Always persist the project rollup for auditability / handoff.
    with open(args.out, "w") as fh:
        json.dump(
            [
                {
                    "owner_group": p.owner_group, "priority": p.priority, "change_type": p.change_type,
                    "asset_count": p.asset_count, "cve_count": p.cve_count, "max_risk": p.max_risk,
                    "candidate_count": p.candidate_count, "sources": p.sources, "top_cves": p.top_cves,
                    "short_description": p.short_description(),
                }
                for p in projects
            ],
            fh,
            indent=2,
        )
    print(f"\nwrote {args.out}")

    if args.assign_group:
        print("\n== assignment ==")
        for p in projects:
            print(f"  {p.short_description()}  ->  assignment_group={p.owner_group}")

    if args.servicenow:
        _route_servicenow(projects, create=args.create)

    return 0


def _route_servicenow(projects, *, create: bool) -> None:
    print(f"\n== ServiceNow change requests ({'CREATE' if create else 'DRY RUN'}) ==")
    client = None
    if create:
        from servicenow import ServiceNowClient
        client = ServiceNowClient.from_env()

    for p in projects:
        payload = {
            "short_description": p.short_description(),
            "assignment_group": p.owner_group,
            "priority": p.priority,
            "change_type": p.change_type,
        }
        if not create:
            print(f"\n[would create] {json.dumps(payload)}")
            print(f"  description:\n    " + p.description().replace("\n", "\n    "))
            continue
        result = client.create_change_request(
            short_description=p.short_description(),
            description=p.description(),
            assignment_group=p.owner_group,
            priority=p.priority,
            change_type=p.change_type,
        )
        print(f"  created {result['number']} for {p.owner_group} -> {result['url']}")


if __name__ == "__main__":
    raise SystemExit(main())
