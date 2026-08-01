"""Unit tests for game-day coverage-exercise analysis."""

from scenarios import (
    Target,
    all_single_outages,
    already_uncovered,
    resilient,
    single_points_of_failure,
    uncovered_after_outage,
)

VANTAGES = ["apac", "emea", "namer"]
TARGETS = [
    Target("pci", reachable_from=["apac", "emea"]),   # resilient
    Target("dmz", reachable_from=["apac", "emea", "namer"]),
    Target("jewels", reachable_from=["apac"]),          # SPOF
    Target("dark", reachable_from=[]),                  # already uncovered
]


def test_already_uncovered():
    assert [t.name for t in already_uncovered(TARGETS)] == ["dark"]


def test_single_points_of_failure():
    assert [t.name for t in single_points_of_failure(TARGETS)] == ["jewels"]


def test_uncovered_after_outage():
    lost = uncovered_after_outage(TARGETS, {"apac"})
    # jewels is only on apac -> lost. pci/dmz survive on emea/namer. dark already had none.
    assert [t.name for t in lost] == ["jewels"]


def test_region_wide_outage():
    lost = uncovered_after_outage(TARGETS, {"apac", "emea"})
    assert {t.name for t in lost} == {"pci", "jewels"}


def test_all_single_outages():
    outages = all_single_outages(VANTAGES, TARGETS)
    assert [t.name for t in outages["apac"]] == ["jewels"]
    assert outages["namer"] == []   # namer outage uncovers nothing


def test_resilient_false_when_spof_or_blind():
    assert resilient(VANTAGES, TARGETS) is False


def test_resilient_true_when_all_double_covered():
    tgts = [
        Target("a", reachable_from=["apac", "emea"]),
        Target("b", reachable_from=["emea", "namer"]),
    ]
    assert resilient(VANTAGES, tgts) is True
