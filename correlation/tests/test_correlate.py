"""Unit tests for cross-platform correlation + coverage."""

from normalize_and_correlate import asset_key, correlate


def f(source, ip, cve, sev=4):
    return {
        "source": source, "asset_id": f"{source}-{ip}", "hostname": "", "ip": ip,
        "cve": cve, "detector_id": "1", "title": "t", "severity": sev,
        "first_seen": "", "last_seen": "",
    }


def test_dedup_same_cve_on_same_asset_across_scanners():
    merged, summary = correlate([
        f("qualys", "10.0.0.1", "CVE-1"),
        f("tenable", "10.0.0.1", "CVE-1"),
    ])
    assert summary["total_findings_deduped"] == 1
    assert summary["raw_findings"] == 2
    assert sorted(merged[0]["sources"]) == ["qualys", "tenable"]


def test_coverage_counts():
    merged, summary = correlate([
        f("qualys", "10.0.0.1", "CVE-1"),
        f("tenable", "10.0.0.1", "CVE-1"),   # same asset -> both
        f("qualys", "10.0.0.2", "CVE-2"),   # qualys only
        f("tenable", "10.0.0.3", "CVE-3"),   # tenable only
    ])
    assert summary["total_assets"] == 3
    assert summary["covered_by_both"] == 1
    assert summary["qualys_only"] == 1
    assert summary["tenable_only"] == 1


def test_severity_takes_max_on_merge():
    merged, _ = correlate([
        f("qualys", "10.0.0.1", "CVE-1", sev=2),
        f("tenable", "10.0.0.1", "CVE-1", sev=4),
    ])
    assert merged[0]["severity"] == 4


def test_asset_key_prefers_ip():
    assert asset_key({"ip": "1.2.3.4", "hostname": "h", "asset_id": "x"}) == "1.2.3.4"
    assert asset_key({"ip": "", "hostname": "h", "asset_id": "x"}) == "h"
    assert asset_key({"ip": "", "hostname": "", "asset_id": "x"}) == "x"
