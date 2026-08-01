"""Unit tests for Qualys triage gating, scoring, and prioritization."""

from qualys_vm.threatintel import ThreatIntel
from qualys_vm.triage import TriageConfig, _is_public, resolve_facts, triage

KEV = {"CVE-2024-3094", "CVE-2021-44228"}
TI = ThreatIntel(kev=KEV, epss={"CVE-2022-0001": 0.97})
CFG = TriageConfig()


def rec(**kw):
    base = {
        "id": "1", "severity": "5", "cve_id": "CVE-2024-3094", "qid": "38945",
        "results": "x", "dns": "h", "ip": "10.0.0.1", "qds": "50",
        "first_found_datetime": "2026-07-01", "last_found_datetime": "2026-08-01",
    }
    base.update(kw)
    return base


def run(records, context=None):
    return triage(records, TI, context or {}, CFG)


# ---- gate: severity -------------------------------------------------------
def test_low_severity_dropped():
    _, stats = run([rec(severity="2")])
    assert stats["kept"] == 0 and stats["drop_severity"] == 1


def test_high_and_critical_pass_severity():
    ctx = {"10.0.0.1": {"internet_facing": True, "business_critical": True, "owner_group": "g"}}
    for sev in ("4", "5"):
        cands, stats = run([rec(severity=sev)], ctx)
        assert stats["kept"] == 1


# ---- gate: exploitability -------------------------------------------------
def test_not_exploitable_dropped():
    # Critical, but CVE not in KEV, low QDS, no EPSS -> not exploitable.
    _, stats = run([rec(cve_id="CVE-2000-9999", qds="10")])
    assert stats["kept"] == 0 and stats["drop_exploit"] == 1


def test_kev_makes_exploitable():
    ctx = {"10.0.0.1": {"internet_facing": True, "business_critical": False, "owner_group": "g"}}
    cands, _ = run([rec(cve_id="CVE-2021-44228", qds="0")], ctx)
    assert cands and "CISA-KEV" in cands[0].exploit_sources


def test_qds_threshold_makes_exploitable():
    ctx = {"10.0.0.1": {"internet_facing": True, "business_critical": False, "owner_group": "g"}}
    cands, _ = run([rec(cve_id="CVE-2000-9999", qds="80")], ctx)
    assert cands and any(s.startswith("QDS=") for s in cands[0].exploit_sources)


# ---- gate: exposure -------------------------------------------------------
def test_no_exposure_dropped():
    # Exploitable + critical, but private IP, low ACS, no context -> dropped.
    _, stats = run([rec(ip="10.0.0.1", asset_criticality_score="1")])
    assert stats["kept"] == 0 and stats["drop_exposure"] == 1


def test_business_only_is_p3_normal():
    ctx = {"10.0.0.1": {"internet_facing": False, "business_critical": True, "owner_group": "db"}}
    cands, _ = run([rec()], ctx)
    assert cands[0].priority == "P3" and cands[0].change_type == "normal"


def test_internet_only_is_p2():
    ctx = {"10.0.0.1": {"internet_facing": True, "business_critical": False, "owner_group": "web"}}
    cands, _ = run([rec()], ctx)
    assert cands[0].priority == "P2"


def test_internet_and_business_is_p1_emergency():
    ctx = {"10.0.0.1": {"internet_facing": True, "business_critical": True, "owner_group": "web"}}
    cands, _ = run([rec(severity="5")], ctx)
    c = cands[0]
    assert c.priority == "P1" and c.change_type == "emergency" and c.risk_score == 100


def test_high_sev_internet_is_not_emergency():
    # Emergency is reserved for Critical + internet-facing + exploitable.
    ctx = {"10.0.0.1": {"internet_facing": True, "business_critical": True, "owner_group": "web"}}
    cands, _ = run([rec(severity="4")], ctx)
    assert cands[0].priority == "P1" and cands[0].change_type == "normal"


# ---- helpers --------------------------------------------------------------
def test_is_public():
    assert _is_public("8.8.8.8") is True
    assert _is_public("10.0.0.5") is False
    assert _is_public("192.168.1.1") is False
    assert _is_public("not-an-ip") is False


def test_fallback_facts_from_acs_and_public_ip():
    facts = resolve_facts(rec(ip="8.8.8.8", asset_criticality_score="5"), {}, CFG)
    assert facts.internet_facing is True and facts.business_critical is True


def test_score_capped_at_100():
    ctx = {"10.0.0.1": {"internet_facing": True, "business_critical": True, "owner_group": "g"}}
    cands, _ = run([rec(severity="5")], ctx)
    assert cands[0].risk_score <= 100
