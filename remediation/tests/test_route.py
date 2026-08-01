"""Tests for reachability-gap routing and ServiceNow payload mapping."""

from route_reachability import dedupe, description, short_description
from servicenow import ServiceNowClient


def gap(**kw):
    base = {"source": "reachability", "type": "MISSING_REACHABILITY", "target": "pci-db",
            "host": "10.20.0.10", "detail": "vantage=apac closed_ports=[443]", "severity": "high"}
    base.update(kw)
    return base


def test_dedupe_collapses_same_type_and_target():
    gaps = [gap(), gap(detail="other"), gap(target="dmz")]
    out = dedupe(gaps)
    assert len(out) == 2
    assert {g["target"] for g in out} == {"pci-db", "dmz"}


def test_descriptions_contain_key_facts():
    g = gap(type="SEGMENTATION_VIOLATION", severity="critical")
    assert "SEGMENTATION_VIOLATION" in short_description(g)
    assert "pci-db" in short_description(g)
    assert "critical" in description(g)


def test_incident_severity_maps_to_urgency_impact(monkeypatch):
    client = ServiceNowClient(instance="dev", user="u", password="p")
    captured = {}
    monkeypatch.setattr(client, "_create", lambda table, payload: captured.update(table=table, **payload) or {})
    client.create_incident(short_description="x", description="y", severity="critical")
    assert captured["table"] == "incident"
    assert captured["urgency"] == "1" and captured["impact"] == "1"


def test_change_request_priority_and_type_mapping(monkeypatch):
    client = ServiceNowClient(instance="dev", user="u", password="p")
    captured = {}
    monkeypatch.setattr(client, "_create", lambda table, payload: captured.update(table=table, **payload) or {})
    client.create_change_request(
        short_description="x", description="y", priority="P1", change_type="emergency"
    )
    assert captured["table"] == "change_request"
    assert captured["type"] == "emergency"
    assert captured["priority"] == "1" and captured["risk"] == "2"
