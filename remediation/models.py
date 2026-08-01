"""Shared models for the remediation layer.

This layer is neutral: it imports neither the qualys nor the tenable codebase. It consumes
the **remediation-candidate** JSONL that each codebase's `triage` module emits, and rolls
candidates up into remediation projects.

Candidate JSONL contract (one object per line) — emitted by both triage modules:
    source, asset_id, hostname, ip, cve, detector_id, title,
    severity (0-4), severity_label, exploitable (bool), exploit_sources [str],
    epss (float|null), in_kev (bool), internet_facing (bool), business_critical (bool),
    owner_group, risk_score (0-100), priority (P1|P2|P3), change_type (emergency|normal),
    reasons [str], first_seen, last_seen
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field


# Lower number = higher urgency, used to pick a project's overall priority.
_PRIO_RANK = {"P1": 1, "P2": 2, "P3": 3}


def load_candidates(paths: list[str]) -> list[dict]:
    records: list[dict] = []
    for p in paths:
        with open(p) as fh:
            records.extend(json.loads(line) for line in fh if line.strip())
    return records


@dataclass
class RemediationProject:
    key: str                       # grouping key (owner group)
    owner_group: str
    priority: str                  # most urgent priority among members
    change_type: str               # emergency if any member needs it
    asset_count: int
    cve_count: int
    candidate_count: int
    max_risk: int
    sources: list = field(default_factory=list)   # ['qualys','tenable']
    top_cves: list = field(default_factory=list)
    members: list = field(default_factory=list)    # raw candidate dicts

    def short_description(self) -> str:
        return (
            f"[{self.priority}] Remediate {self.cve_count} exploitable vuln(s) on "
            f"{self.asset_count} asset(s) — {self.owner_group}"
        )

    def description(self) -> str:
        lines = [
            f"Remediation project for asset owner group: {self.owner_group}",
            f"Priority: {self.priority}   Change type: {self.change_type}   Max risk: {self.max_risk}/100",
            f"Scanners: {', '.join(sorted(self.sources))}",
            f"Assets: {self.asset_count}   Unique CVEs: {self.cve_count}   Findings: {self.candidate_count}",
            "",
            "Top findings (by risk):",
        ]
        for m in sorted(self.members, key=lambda x: x["risk_score"], reverse=True)[:10]:
            flags = []
            if m["internet_facing"]:
                flags.append("internet-facing")
            if m["business_critical"]:
                flags.append("business-critical")
            if m["in_kev"]:
                flags.append("KEV")
            lines.append(
                f"  - {m['severity_label']} {m['cve'] or m['detector_id']} on "
                f"{m['hostname'] or m['ip']} (risk {m['risk_score']}; {', '.join(flags)}) [{m['source']}]"
            )
        return "\n".join(lines)


def build_projects(candidates: list[dict]) -> list[RemediationProject]:
    """Group triaged candidates into one project per asset-owner group."""
    groups: dict[str, list[dict]] = {}
    for c in candidates:
        groups.setdefault(c.get("owner_group") or "unassigned", []).append(c)

    projects: list[RemediationProject] = []
    for group, members in groups.items():
        cves = sorted({m["cve"] for m in members if m["cve"]})
        assets = {m["asset_id"] or m["ip"] or m["hostname"] for m in members}
        priority = min((m["priority"] for m in members), key=lambda p: _PRIO_RANK.get(p, 9))
        change_type = "emergency" if any(m["change_type"] == "emergency" for m in members) else "normal"
        projects.append(
            RemediationProject(
                key=group,
                owner_group=group,
                priority=priority,
                change_type=change_type,
                asset_count=len(assets),
                cve_count=len(cves),
                candidate_count=len(members),
                max_risk=max(m["risk_score"] for m in members),
                sources=sorted({m["source"] for m in members}),
                top_cves=cves[:15],
                members=members,
            )
        )
    # Most urgent, highest-risk projects first.
    projects.sort(key=lambda p: (_PRIO_RANK.get(p.priority, 9), -p.max_risk))
    return projects
