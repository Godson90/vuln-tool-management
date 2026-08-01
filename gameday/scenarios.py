"""Coverage-exercise / game-day analysis.

Answers the continuity question the JD calls for: if a scanner (or a whole region) goes
down, does scan coverage survive? It works on a *coverage model* — which vantages can reach
which targets — and reports:

  * already-uncovered  targets no vantage can reach right now (a live blind spot)
  * SPOF               targets reachable from exactly one vantage (a single outage kills them)
  * outage impact      per simulated vantage outage, which targets lose all coverage

Tabletop by default (reads a declared coverage world — never touches production). The same
analysis runs on a live coverage map exported from the reachability layer.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import yaml


@dataclass
class Target:
    name: str
    reachable_from: list = field(default_factory=list)  # vantages that can currently reach it
    host: str = ""
    scope: list = field(default_factory=list)           # vantages allowed to cover it (metadata)


def load_world(path: str) -> tuple[list, list]:
    raw = yaml.safe_load(open(path))
    vantages = list(raw.get("vantages", []))
    targets = [Target(**t) for t in raw.get("targets", [])]
    return vantages, targets


def already_uncovered(targets: list) -> list:
    """Targets no vantage reaches right now."""
    return [t for t in targets if not t.reachable_from]


def single_points_of_failure(targets: list) -> list:
    """Targets reachable from exactly one vantage — a single outage removes coverage."""
    return [t for t in targets if len(set(t.reachable_from)) == 1]


def uncovered_after_outage(targets: list, down: set) -> list:
    """Targets that lose ALL coverage when the `down` vantages go offline."""
    return [t for t in targets if t.reachable_from and not (set(t.reachable_from) - down)]


def all_single_outages(vantages: list, targets: list) -> dict:
    """Map each vantage -> targets that would be uncovered if only that vantage went down."""
    return {v: uncovered_after_outage(targets, {v}) for v in vantages}


def resilient(vantages: list, targets: list) -> bool:
    """True iff no single-vantage outage uncovers any target and nothing is already uncovered."""
    if already_uncovered(targets):
        return False
    return all(not lost for lost in all_single_outages(vantages, targets).values())
