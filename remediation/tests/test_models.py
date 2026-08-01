"""Unit tests for remediation project rollup."""

from models import build_projects


def cand(**kw):
    base = {
        "source": "qualys", "asset_id": "a1", "hostname": "h1", "ip": "10.0.0.1",
        "cve": "CVE-2024-3094", "detector_id": "1", "title": "t", "severity": 4,
        "severity_label": "Critical", "exploitable": True, "exploit_sources": ["CISA-KEV"],
        "epss": None, "in_kev": True, "internet_facing": True, "business_critical": True,
        "owner_group": "web", "risk_score": 100, "priority": "P1", "change_type": "emergency",
        "reasons": [], "first_seen": "", "last_seen": "",
    }
    base.update(kw)
    return base


def test_groups_by_owner():
    projects = build_projects([cand(owner_group="web"), cand(owner_group="db", asset_id="a2")])
    assert {p.owner_group for p in projects} == {"web", "db"}


def test_priority_rollup_takes_most_urgent():
    projects = build_projects([
        cand(owner_group="web", priority="P3", change_type="normal", asset_id="a1"),
        cand(owner_group="web", priority="P1", change_type="emergency", asset_id="a2"),
    ])
    assert len(projects) == 1
    assert projects[0].priority == "P1" and projects[0].change_type == "emergency"


def test_counts_assets_cves_sources():
    p = build_projects([
        cand(owner_group="web", asset_id="a1", ip="10.0.0.1", cve="CVE-1", source="qualys"),
        cand(owner_group="web", asset_id="a1", ip="10.0.0.1", cve="CVE-2", source="tenable"),
        cand(owner_group="web", asset_id="a2", ip="10.0.0.2", cve="CVE-1", source="tenable"),
    ])[0]
    assert p.asset_count == 2
    assert p.cve_count == 2
    assert set(p.sources) == {"qualys", "tenable"}
    assert p.candidate_count == 3


def test_projects_sorted_by_priority_then_risk():
    projects = build_projects([
        cand(owner_group="low", priority="P3", risk_score=70, asset_id="a1"),
        cand(owner_group="high", priority="P1", risk_score=90, asset_id="a2"),
    ])
    assert projects[0].owner_group == "high"


def test_descriptions_render():
    p = build_projects([cand()])[0]
    assert "P1" in p.short_description()
    assert "web" in p.description() and "CVE-2024-3094" in p.description()
