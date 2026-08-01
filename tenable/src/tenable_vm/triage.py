"""Tenable triage: turn exported vulns into prioritized remediation candidates.

Focus (per program policy): High/Critical vulnerabilities that are **exploitable**, on
assets that are **internet-facing** and/or **business-critical**.

Signals:
  * severity      -- Tenable severity label high / critical.
  * exploitable   -- plugin.exploit_available, VPR >= 7, CISA KEV, or EPSS >= threshold.
  * exposure      -- internet_facing / business_critical from CMDB context (authoritative),
                     with public-IP + Asset Criticality Rating (ACR) fallback.

Emits the shared **remediation-candidate** JSONL contract (see remediation/README.md).
No import of the qualys codebase or the remediation layer — data contract only.

Run:
    python -m tenable_vm.triage --out tenable_candidates.jsonl --context cmdb.json --kev kev.json
    python -m tenable_vm.triage --input replay.jsonl --out c.jsonl   # offline replay
"""

from __future__ import annotations

import argparse
import ipaddress
import json
from dataclasses import asdict, dataclass, field
from typing import Iterable

from tenable_vm import config
from tenable_vm.client import TenableClient
from tenable_vm.threatintel import ThreatIntel

_SEV_NORM = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass
class TriageConfig:
    severities: set = field(default_factory=lambda: {"critical", "high"})
    epss_threshold: float = 0.5
    vpr_threshold: float = 7.0
    business_acr_threshold: int = 7  # Tenable ACR 1-10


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
    severity: int
    severity_label: str
    exploitable: bool
    exploit_sources: list
    epss: float | None
    in_kev: bool
    internet_facing: bool
    business_critical: bool
    owner_group: str
    risk_score: int
    priority: str
    change_type: str
    reasons: list
    first_seen: str
    last_seen: str


def _is_public(ip: str) -> bool:
    try:
        return not ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def resolve_facts(asset: dict, context: dict[str, dict], cfg: TriageConfig) -> AssetFacts:
    key = asset.get("ipv4") or asset.get("hostname") or asset.get("uuid", "")
    ctx = context.get(key) or context.get(asset.get("hostname", ""), {})
    if ctx:
        return AssetFacts(
            internet_facing=bool(ctx.get("internet_facing", False)),
            business_critical=bool(ctx.get("business_critical", False)),
            owner_group=ctx.get("owner_group", "unassigned"),
        )
    acr = asset.get("acr_score") or 0
    return AssetFacts(
        internet_facing=_is_public(asset.get("ipv4", "")),
        business_critical=int(acr or 0) >= cfg.business_acr_threshold,
        owner_group="unassigned",
    )


def _exploitable(cve: str, plugin: dict, ti: ThreatIntel, cfg: TriageConfig) -> tuple[bool, list, float | None, bool]:
    sources: list[str] = []
    if plugin.get("exploit_available"):
        sources.append("exploit-available")
    vpr = (plugin.get("vpr") or {}).get("score")
    if vpr is not None and float(vpr) >= cfg.vpr_threshold:
        sources.append(f"VPR={vpr}")
    in_kev = ti.is_kev(cve)
    if in_kev:
        sources.append("CISA-KEV")
    epss = ti.epss_score(cve)
    if epss is not None and epss >= cfg.epss_threshold:
        sources.append(f"EPSS={epss:.2f}")
    return (bool(sources), sources, epss, in_kev)


def _score_and_rank(sev_label: str, facts: AssetFacts, exploitable: bool) -> tuple[int, str, str]:
    base = {"critical": 50, "high": 35}.get(sev_label, 20)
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
    change_type = "emergency" if (facts.internet_facing and exploitable and sev_label == "critical") else "normal"
    return score, priority, change_type


def triage(records: Iterable[dict], ti: ThreatIntel, context: dict, cfg: TriageConfig) -> tuple[list[Candidate], dict]:
    out: list[Candidate] = []
    stats = {"seen": 0, "kept": 0, "drop_severity": 0, "drop_exploit": 0, "drop_exposure": 0}

    for rec in records:
        stats["seen"] += 1
        sev_label = str(rec.get("severity", "info")).lower()
        if sev_label not in cfg.severities:
            stats["drop_severity"] += 1
            continue

        asset = rec.get("asset", {})
        plugin = rec.get("plugin", {})
        cves = plugin.get("cve", []) or [""]
        # Evaluate exploitability against the most severe CVE signal on the plugin.
        best = max(
            (_exploitable(c, plugin, ti, cfg) + (c,) for c in cves),
            key=lambda t: (t[0], t[2] or 0),
        )
        exploitable, sources, epss, in_kev, cve = best
        if not exploitable:
            stats["drop_exploit"] += 1
            continue

        facts = resolve_facts(asset, context, cfg)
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
                source="tenable",
                asset_id=asset.get("uuid", ""),
                hostname=asset.get("hostname", ""),
                ip=asset.get("ipv4", ""),
                cve=cve,
                detector_id=str(plugin.get("id", "")),
                title=plugin.get("name", ""),
                severity=_SEV_NORM.get(sev_label, 0),
                severity_label=sev_label.capitalize(),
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
                first_seen=rec.get("first_found", ""),
                last_seen=rec.get("last_found", ""),
            )
        )
        stats["kept"] += 1
    return out, stats


def _load_context(path: str | None) -> dict:
    if not path:
        return {}
    import yaml
    with open(path) as fh:
        return yaml.safe_load(fh) or {}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Tenable triage -> remediation candidates")
    parser.add_argument("--config", default="config/config.yaml")
    parser.add_argument("--out", default="tenable_candidates.jsonl")
    parser.add_argument("--context", help="CMDB asset context (json/yaml): ip/host -> facts")
    parser.add_argument("--kev", help="CISA KEV json cache")
    parser.add_argument("--epss", help="EPSS json cache {cve: score}")
    parser.add_argument("--input", help="replay export records from JSONL instead of the API")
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
        client = TenableClient(c.access_key, c.secret_key, c.base_url)
        records = list(client.export_vulns(severities=["high", "critical"], state=["open"]))

    if args.refresh_intel:
        all_cves = [cve for r in records for cve in (r.get("plugin", {}).get("cve") or [])]
        ti.refresh_online(all_cves)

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
