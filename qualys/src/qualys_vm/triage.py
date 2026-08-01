"""Qualys triage: turn raw detections into prioritized remediation candidates.

Focus (per program policy): High/Critical vulnerabilities that are **exploitable**, on
assets that are **internet-facing** and/or **business-critical**. Everything else is
filtered out so remediation effort lands where real risk is.

Signals:
  * severity      -- Qualys QID severity 4 (High) / 5 (Critical).
  * exploitable   -- CISA KEV membership, EPSS >= threshold, or Qualys QDS >= 70.
  * exposure      -- internet_facing / business_critical from the CMDB asset context
                     (authoritative), with a public-IP / criticality-score fallback.

Emits the shared **remediation-candidate** JSONL contract (see remediation/README.md),
consumed by the neutral `remediation/` layer to build projects / ServiceNow changes.
No import of the tenable codebase or the remediation layer — data contract only.

Run:
    python -m qualys_vm.triage --out qualys_candidates.jsonl \
        --context cmdb.json --kev kev.json
    python -m qualys_vm.triage --input replay.jsonl --out c.jsonl   # offline replay
"""

from __future__ import annotations

import argparse
import ipaddress
import json
from dataclasses import asdict, dataclass, field
from typing import Iterable

from qualys_vm import config
from qualys_vm.client import QualysClient
from qualys_vm.threatintel import ThreatIntel

_SEV_LABEL = {5: "Critical", 4: "High", 3: "Medium", 2: "Low", 1: "Info"}
_SEV_NORM = {5: 4, 4: 3, 3: 2, 2: 1, 1: 0}


@dataclass
class TriageConfig:
    severities: set = field(default_factory=lambda: {"High", "Critical"})
    epss_threshold: float = 0.5
    qds_threshold: int = 70
    business_acs_threshold: int = 4  # Qualys Asset Criticality Score 1-5


@dataclass
class AssetFacts:
    internet_facing: bool
    business_critical: bool
    owner_group: str


@dataclass
class Candidate:
    source: str
    asset_id: str
    hostname: str
    ip: str
    cve: str
    detector_id: str
    title: str
    severity: int          # normalized 0-4
    severity_label: str
    exploitable: bool
    exploit_sources: list
    epss: float | None
    in_kev: bool
    internet_facing: bool
    business_critical: bool
    owner_group: str
    risk_score: int        # 0-100
    priority: str          # P1 | P2 | P3
    change_type: str       # emergency | normal
    reasons: list
    first_seen: str
    last_seen: str


def _is_public(ip: str) -> bool:
    try:
        return not ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def resolve_facts(record: dict, context: dict[str, dict], cfg: TriageConfig) -> AssetFacts:
    """CMDB context is authoritative; fall back to heuristics when an asset is unknown."""
    key = record.get("ip") or record.get("dns") or record.get("id", "")
    ctx = context.get(key) or context.get(record.get("dns", ""), {})
    if ctx:
        return AssetFacts(
            internet_facing=bool(ctx.get("internet_facing", False)),
            business_critical=bool(ctx.get("business_critical", False)),
            owner_group=ctx.get("owner_group", "unassigned"),
        )
    # Fallbacks: public IP => internet-facing; Qualys ACS => business-critical.
    acs = record.get("asset_criticality_score") or record.get("acs") or "0"
    return AssetFacts(
        internet_facing=_is_public(record.get("ip", "")),
        business_critical=int(acs or 0) >= cfg.business_acs_threshold,
        owner_group="unassigned",
    )


def _exploitable(cve: str, record: dict, ti: ThreatIntel, cfg: TriageConfig) -> tuple[bool, list, float | None, bool]:
    sources: list[str] = []
    in_kev = ti.is_kev(cve)
    if in_kev:
        sources.append("CISA-KEV")
    epss = ti.epss_score(cve)
    if epss is not None and epss >= cfg.epss_threshold:
        sources.append(f"EPSS={epss:.2f}")
    qds = record.get("qds")
    if qds and str(qds).isdigit() and int(qds) >= cfg.qds_threshold:
        sources.append(f"QDS={qds}")
    return (bool(sources), sources, epss, in_kev)


def _score_and_rank(sev_label: str, facts: AssetFacts, exploitable: bool) -> tuple[int, str, str]:
    base = {"Critical": 50, "High": 35}.get(sev_label, 20)
    score = base + (25 if exploitable else 0)
    score += 15 if facts.internet_facing else 0
    score += 10 if facts.business_critical else 0
    score = min(score, 100)

    if facts.internet_facing and facts.business_critical:
        priority = "P1"
    elif facts.internet_facing:
        priority = "P2"
    else:
        priority = "P3"
    # Internet-facing + exploitable + Critical warrants an emergency change.
    change_type = "emergency" if (facts.internet_facing and exploitable and sev_label == "Critical") else "normal"
    return score, priority, change_type


def triage(records: Iterable[dict], ti: ThreatIntel, context: dict, cfg: TriageConfig) -> tuple[list[Candidate], dict]:
    out: list[Candidate] = []
    stats = {"seen": 0, "kept": 0, "drop_severity": 0, "drop_exploit": 0, "drop_exposure": 0}

    for rec in records:
        stats["seen"] += 1
        sev_raw = int(rec.get("severity", "0") or 0)
        sev_label = _SEV_LABEL.get(sev_raw, "Info")
        if sev_label not in cfg.severities:
            stats["drop_severity"] += 1
            continue

        cve = rec.get("cve_id", "") or ""
        exploitable, sources, epss, in_kev = _exploitable(cve, rec, ti, cfg)
        if not exploitable:
            stats["drop_exploit"] += 1
            continue

        facts = resolve_facts(rec, context, cfg)
        if not (facts.internet_facing or facts.business_critical):
            stats["drop_exposure"] += 1
            continue

        score, priority, change_type = _score_and_rank(sev_label, facts, exploitable)
        reasons = [f"severity={sev_label}", "exploitable:" + "+".join(sources)]
        if facts.internet_facing:
            reasons.append("internet-facing")
        if facts.business_critical:
            reasons.append("business-critical")

        out.append(
            Candidate(
                source="qualys",
                asset_id=rec.get("id", ""),
                hostname=rec.get("dns", rec.get("netbios", "")),
                ip=rec.get("ip", ""),
                cve=cve,
                detector_id=rec.get("qid", ""),
                title=(rec.get("results", "") or rec.get("title", ""))[:120],
                severity=_SEV_NORM.get(sev_raw, 0),
                severity_label=sev_label,
                exploitable=True,
                exploit_sources=sources,
                epss=epss,
                in_kev=in_kev,
                internet_facing=facts.internet_facing,
                business_critical=facts.business_critical,
                owner_group=facts.owner_group,
                risk_score=score,
                priority=priority,
                change_type=change_type,
                reasons=reasons,
                first_seen=rec.get("first_found_datetime", ""),
                last_seen=rec.get("last_found_datetime", ""),
            )
        )
        stats["kept"] += 1
    return out, stats


def _load_context(path: str | None) -> dict:
    if not path:
        return {}
    import yaml  # yaml.safe_load also parses JSON
    with open(path) as fh:
        return yaml.safe_load(fh) or {}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Qualys triage -> remediation candidates")
    parser.add_argument("--config", default="config/config.yaml")
    parser.add_argument("--out", default="qualys_candidates.jsonl")
    parser.add_argument("--context", help="CMDB asset context (json/yaml): ip/host -> facts")
    parser.add_argument("--kev", help="CISA KEV json cache")
    parser.add_argument("--epss", help="EPSS json cache {cve: score}")
    parser.add_argument("--input", help="replay raw detections from JSONL instead of the API")
    parser.add_argument("--refresh-intel", action="store_true", help="fetch KEV/EPSS online")
    args = parser.parse_args(argv)

    context = _load_context(args.context)
    ti = ThreatIntel.from_cache(args.kev, args.epss)
    cfg = TriageConfig()

    if args.input:
        with open(args.input) as fh:
            records = [json.loads(line) for line in fh if line.strip()]
    else:
        c = config.load(args.config)
        client = QualysClient(c.base_url, c.username, c.password)
        records = list(client.host_detections(severities="4,5"))

    if args.refresh_intel:
        ti.refresh_online([r.get("cve_id", "") for r in records])

    candidates, stats = triage(records, ti, context, cfg)
    candidates.sort(key=lambda c: c.risk_score, reverse=True)
    with open(args.out, "w") as fh:
        for c in candidates:
            fh.write(json.dumps(asdict(c)) + "\n")

    print(json.dumps(stats, indent=2))
    by_p = {p: sum(1 for c in candidates if c.priority == p) for p in ("P1", "P2", "P3")}
    print(f"kept {stats['kept']} candidates {by_p} -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
