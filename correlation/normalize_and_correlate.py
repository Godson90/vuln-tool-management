"""Cross-platform coverage + correlation over the shared finding contract.

This is the ONLY place Qualys and Tenable data meet, and it does so through files, not
imports — it reads the normalized JSONL that each codebase emits independently. Neither
codebase depends on the other; this layer depends on the data contract they both honor.

It answers the JD questions:
  * detection coverage — which assets are seen by both scanners vs. only one (blind spots)?
  * correlation — dedup the same CVE-on-asset reported by both into one record.

Run:
    python normalize_and_correlate.py qualys_findings.jsonl tenable_findings.jsonl \
        --out correlated.jsonl
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict


def load(paths: list[str]) -> list[dict]:
    records: list[dict] = []
    for p in paths:
        with open(p) as fh:
            records.extend(json.loads(line) for line in fh if line.strip())
    return records


def asset_key(rec: dict) -> str:
    # Prefer IP, fall back to hostname, then platform asset id.
    return rec.get("ip") or rec.get("hostname") or rec.get("asset_id") or "unknown"


def correlate(records: list[dict]) -> tuple[list[dict], dict]:
    # Dedup identical (asset, cve) findings reported by both scanners into one row that
    # remembers which sources corroborated it — corroboration raises confidence.
    merged: dict[tuple[str, str], dict] = {}
    coverage: dict[str, set[str]] = defaultdict(set)

    for rec in records:
        akey = asset_key(rec)
        coverage[akey].add(rec["source"])
        dkey = (akey, rec.get("cve") or rec.get("detector_id", ""))
        if dkey not in merged:
            merged[dkey] = {**rec, "sources": [rec["source"]]}
        else:
            existing = merged[dkey]
            if rec["source"] not in existing["sources"]:
                existing["sources"].append(rec["source"])
            existing["severity"] = max(existing["severity"], rec["severity"])

    both = sum(1 for s in coverage.values() if len(s) >= 2)
    only_q = sum(1 for s in coverage.values() if s == {"qualys"})
    only_t = sum(1 for s in coverage.values() if s == {"tenable"})
    summary = {
        "total_assets": len(coverage),
        "covered_by_both": both,
        "qualys_only": only_q,
        "tenable_only": only_t,
        "total_findings_deduped": len(merged),
        "raw_findings": len(records),
    }
    return list(merged.values()), summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Correlate normalized findings")
    parser.add_argument("inputs", nargs="+", help="one or more *_findings.jsonl files")
    parser.add_argument("--out", default="correlated.jsonl")
    args = parser.parse_args(argv)

    records = load(args.inputs)
    merged, summary = correlate(records)
    with open(args.out, "w") as fh:
        for rec in merged:
            fh.write(json.dumps(rec) + "\n")

    print(json.dumps(summary, indent=2))
    print(f"\nwrote {len(merged)} correlated findings -> {args.out}")
    # Coverage blind spots are the actionable output — assets only one scanner can see.
    gap = summary["qualys_only"] + summary["tenable_only"]
    if gap:
        print(f"COVERAGE GAP: {gap} assets seen by only one scanner — investigate reachability.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
