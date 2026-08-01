"""Build and evaluate the reachability matrix: vantages x targets -> cells."""

from __future__ import annotations

from typing import Callable

from models import Cell, Target, Vantage, in_scope, observed_state, status_for
from prober import Prober


def build_matrix(
    vantages: list[Vantage],
    targets: list[Target],
    prober_for: Callable[[Vantage], Prober],
) -> list[Cell]:
    cells: list[Cell] = []
    for v in vantages:
        prober = prober_for(v)
        for t in targets:
            if not in_scope(t, v):
                continue
            open_ports = [p for p in t.ports if prober.probe(t.host, p)]
            closed_ports = [p for p in t.ports if p not in open_ports]
            observed = observed_state(open_ports, t.ports)
            cells.append(
                Cell(
                    vantage=v.name,
                    target=t.name,
                    expected=t.expected,
                    observed=observed,
                    open_ports=open_ports,
                    closed_ports=closed_ports,
                    status=status_for(t.expected, observed),
                )
            )
    return cells


def gaps(cells: list[Cell]) -> list[Cell]:
    """Only the cells that violate expectation — the actionable output."""
    return [c for c in cells if c.status != "OK"]
