"""Export Qualys host detections into the shared normalized finding schema.

Both the Qualys and Tenable codebases emit the SAME JSONL record shape so the top-level
`correlation/` step can union them without importing either codebase. This is the only
coupling between the two platforms — a data contract, not a code dependency.

Shared record schema (one JSON object per line):
    source, asset_id, hostname, ip, cve, detector_id, title, severity(0-4),
    first_seen, last_seen

Run:
    python -m qualys_vm.findings.export_findings --out qualys_findings.jsonl
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass

from qualys_vm import config
from qualys_vm.client import QualysClient

# Qualys severity is 1-5; normalize to the shared 0-4 scale (Info..Critical).
_SEV = {"1": 0, "2": 1, "3": 2, "4": 3, "5": 4}


@dataclass
class Finding:
    source: str
    asset_id: str
    hostname: str
    ip: str
    cve: str
    detector_id: str   # Qualys QID
    title: str
    severity: int
    first_seen: str
    last_seen: str


def collect(client: QualysClient, severities: str = "3,4,5") -> list[Finding]:
    out: list[Finding] = []
    for row in client.host_detections(severities=severities):
        out.append(
            Finding(
                source="qualys",
                asset_id=row.get("id", ""),
                hostname=row.get("dns", row.get("netbios", "")),
                ip=row.get("ip", ""),
                cve=row.get("cve_id", ""),
                detector_id=row.get("qid", ""),
                title=(row.get("results", "") or "")[:120],
                severity=_SEV.get(row.get("severity", ""), 0),
                first_seen=row.get("first_found_datetime", ""),
                last_seen=row.get("last_found_datetime", ""),
            )
        )
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export + normalize Qualys findings")
    parser.add_argument("--config", default="config/config.yaml")
    parser.add_argument("--out", default="qualys_findings.jsonl")
    args = parser.parse_args(argv)

    cfg = config.load(args.config)
    client = QualysClient(cfg.base_url, cfg.username, cfg.password)
    findings = collect(client)
    with open(args.out, "w") as fh:
        for f in findings:
            fh.write(json.dumps(asdict(f)) + "\n")
    print(f"wrote {len(findings)} Qualys findings -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
