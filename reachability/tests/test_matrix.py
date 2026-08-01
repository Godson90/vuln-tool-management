"""Unit tests for the reachability matrix + gap detection."""

from check_reachability import build_world
from matrix import build_matrix, gaps
from models import (
    BLOCKED,
    MISSING_REACHABILITY,
    OK,
    REACHABLE,
    SEGMENTATION_VIOLATION,
    Target,
    Vantage,
    observed_state,
    status_for,
)
from prober import SimulatedProber


def factory(open_maps):
    """Return a prober_for that gives each vantage its own SimulatedProber."""
    return lambda v: SimulatedProber(open_maps.get(v.name, {}))


def test_observed_state_requires_all_ports():
    assert observed_state([443, 1433], [443, 1433]) == REACHABLE
    assert observed_state([443], [443, 1433]) == BLOCKED


def test_status_for_matrix():
    assert status_for(REACHABLE, REACHABLE) == OK
    assert status_for(BLOCKED, BLOCKED) == OK
    assert status_for(REACHABLE, BLOCKED) == MISSING_REACHABILITY
    assert status_for(BLOCKED, REACHABLE) == SEGMENTATION_VIOLATION


def test_reachable_target_ok_and_gap():
    vantages = [Vantage("apac", "apac"), Vantage("namer", "namer")]
    targets = [Target("db", "10.20.0.10", [1433, 443], expected="reachable")]
    open_maps = {
        "apac": {("10.20.0.10", 1433): True, ("10.20.0.10", 443): True},   # fully reachable
        "namer": {("10.20.0.10", 1433): True},                              # 443 blocked
    }
    cells = build_matrix(vantages, targets, factory(open_maps))
    by_v = {c.vantage: c for c in cells}
    assert by_v["apac"].status == OK
    assert by_v["namer"].status == MISSING_REACHABILITY
    assert by_v["namer"].closed_ports == [443]
    assert len(gaps(cells)) == 1


def test_segmentation_violation():
    vantages = [Vantage("namer", "namer")]
    targets = [Target("ot", "10.99.0.5", [502], expected="blocked")]
    open_maps = {"namer": {("10.99.0.5", 502): True}}  # should be blocked but is open
    cells = build_matrix(vantages, targets, factory(open_maps))
    assert cells[0].status == SEGMENTATION_VIOLATION


def test_blocked_expected_and_blocked_observed_is_ok():
    vantages = [Vantage("namer", "namer")]
    targets = [Target("ot", "10.99.0.5", [502], expected="blocked")]
    cells = build_matrix(vantages, targets, factory({"namer": {}}))
    assert cells[0].status == OK
    assert gaps(cells) == []


def test_scope_filters_out_of_region_vantages():
    vantages = [Vantage("apac", "apac"), Vantage("namer", "namer")]
    targets = [Target("db", "10.20.0.10", [443], expected="reachable", scope=["apac"])]
    open_maps = {"apac": {("10.20.0.10", 443): True}}
    cells = build_matrix(vantages, targets, factory(open_maps))
    assert len(cells) == 1 and cells[0].vantage == "apac"


def test_build_world_generates_gameday_model():
    vantages = [Vantage("apac", "apac"), Vantage("emea", "emea"), Vantage("namer", "namer")]
    targets = [
        Target("db", "10.20.0.10", [443], expected="reachable"),
        Target("dark", "10.99.0.9", [443], expected="reachable"),
    ]
    open_maps = {
        "apac": {("10.20.0.10", 443): True},
        "emea": {("10.20.0.10", 443): True},
        "namer": {},   # reaches nothing
    }
    cells = build_matrix(vantages, targets, factory(open_maps))
    world = build_world(cells, vantages, targets)
    assert world["vantages"] == ["apac", "emea", "namer"]
    by_name = {t["name"]: t for t in world["targets"]}
    # db is reached by apac+emea; dark is a live blind spot (no vantage).
    assert by_name["db"]["reachable_from"] == ["apac", "emea"]
    assert by_name["dark"]["reachable_from"] == []
