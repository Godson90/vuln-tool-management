"""Export Tenable findings into the shared normalized finding schema.

Emits the SAME JSONL record shape as the Qualys codebase so `../../correlation/` can union
both without importing either. Data contract, not code dependency.

Shared record schema (one JSON object per line):
    source, asset_id, hostname, ip, cve, detector_id, title, severity(0-4),
    first_seen, last_seen

Run:
    python -m tenable_vm.findings.export_findings --out tenable_findings.jsonl
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass

from tenable_vm import config
from tenable_vm.client import TenableClient

# Tenable severity is a 0-4 label; map to the shared 0-4 integer scale.
_SEV = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Finding:
    source: str
    asset_id: str
    hostname: str
    ip: str
    cve: str
    detector_id: str   # Tenable plugin id
    title: str
    severity: int
    first_seen: str
    last_seen: str


def collect(client: TenableClient) -> list[Finding]:
    out: list[Finding] = []
    for row in client.export_vulns(severities=["medium", "high", "critical"], state=["open"]):
        asset = row.get("asset", {})
        plugin = row.get("plugin", {})
        cves = plugin.get("cve", []) or [""]
        for cve in cves:
            out.append(
                Finding(
                    source="tenable",
                    asset_id=asset.get("uuid", ""),
                    hostname=asset.get("hostname", ""),
                    ip=asset.get("ipv4", ""),
                    cve=cve,
                    detector_id=str(plugin.get("id", "")),
                    title=plugin.get("name", ""),
                    severity=_SEV.get(row.get("severity", "info"), 0),
                    first_seen=row.get("first_found", ""),
                    last_seen=row.get("last_found", ""),
                )
            )
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export + normalize Tenable findings")
    parser.add_argument("--config", default="config/config.yaml")
    parser.add_argument("--out", default="tenable_findings.jsonl")
    args = parser.parse_args(argv)

    cfg = config.load(args.config)
    client = TenableClient(cfg.access_key, cfg.secret_key, cfg.base_url)
    findings = collect(client)
    with open(args.out, "w") as fh:
        for f in findings:
            fh.write(json.dumps(asdict(f)) + "\n")
    print(f"wrote {len(findings)} Tenable findings -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
