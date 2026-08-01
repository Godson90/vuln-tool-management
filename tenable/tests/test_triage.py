"""Unit tests for Tenable triage gating, scoring, and prioritization."""

from tenable_vm.threatintel import ThreatIntel
from tenable_vm.triage import TriageConfig, resolve_facts, triage

KEV = {"CVE-2023-34362"}
TI = ThreatIntel(kev=KEV, epss={"CVE-2022-0001": 0.9})
CFG = TriageConfig()


def rec(severity="critical", *, cves=None, exploit=False, vpr=None, ip="10.0.0.1", acr=0):
    plugin = {"id": "1", "name": "n", "cve": cves if cves is not None else ["CVE-2023-34362"]}
    if exploit:
        plugin["exploit_available"] = True
    if vpr is not None:
        plugin["vpr"] = {"score": vpr}
    return {
        "severity": severity, "first_found": "2026-07-01", "last_found": "2026-08-01",
        "asset": {"uuid": "a", "hostname": "h", "ipv4": ip, "acr_score": acr},
        "plugin": plugin,
    }


def run(records, context=None):
    return triage(records, TI, context or {}, CFG)


def test_medium_dropped():
    _, stats = run([rec(severity="medium", exploit=True)])
    assert stats["kept"] == 0 and stats["drop_severity"] == 1


def test_no_exploit_signal_dropped():
    _, stats = run([rec(cves=["CVE-2000-0000"], exploit=False, vpr=1.0)])
    assert stats["kept"] == 0 and stats["drop_exploit"] == 1


def test_exploit_available_passes():
    ctx = {"10.0.0.1": {"internet_facing": True, "business_critical": True, "owner_group": "g"}}
    cands, _ = run([rec(cves=["CVE-2000-0000"], exploit=True)], ctx)
    assert cands and "exploit-available" in cands[0].exploit_sources


def test_vpr_threshold_passes():
    ctx = {"10.0.0.1": {"internet_facing": True, "business_critical": False, "owner_group": "g"}}
    cands, _ = run([rec(cves=["CVE-2000-0000"], vpr=8.5)], ctx)
    assert cands and any(s.startswith("VPR=") for s in cands[0].exploit_sources)


def test_no_exposure_dropped():
    _, stats = run([rec(exploit=True, ip="10.0.0.1", acr=2)])
    assert stats["kept"] == 0 and stats["drop_exposure"] == 1


def test_p1_emergency_for_critical_internet_business():
    ctx = {"10.0.0.1": {"internet_facing": True, "business_critical": True, "owner_group": "web"}}
    cands, _ = run([rec(severity="critical", exploit=True)], ctx)
    c = cands[0]
    assert c.priority == "P1" and c.change_type == "emergency"


def test_acr_fallback_business_critical():
    # No context; public IP + high ACR should yield internet + business via fallback.
    cands, _ = run([rec(exploit=True, ip="8.8.8.8", acr=9)])
    c = cands[0]
    assert c.internet_facing is True and c.business_critical is True and c.priority == "P1"


def test_best_cve_selects_kev_among_many():
    ctx = {"10.0.0.1": {"internet_facing": True, "business_critical": False, "owner_group": "g"}}
    cands, _ = run([rec(cves=["CVE-2000-0000", "CVE-2023-34362"], exploit=False, vpr=1.0)], ctx)
    # KEV member should win selection and mark the candidate exploitable.
    assert cands and cands[0].cve == "CVE-2023-34362" and cands[0].in_kev is True


def test_fallback_facts():
    facts = resolve_facts({"ipv4": "8.8.8.8", "acr_score": 8}, {}, CFG)
    assert facts.internet_facing and facts.business_critical
