"""Models for scan-reachability validation.

Answers the JD duty: ensure scan reachability across segmented networks, cloud workloads,
and hybrid environments. A scanner that can't reach a target produces a silent coverage
blind spot — worse than a finding, because nobody sees the asset at all.

The matrix is a two-way check:
  * MISSING_REACHABILITY   expected reachable, observed blocked  -> scanner blind spot / firewall gap
  * SEGMENTATION_VIOLATION expected blocked,   observed reachable -> unexpected exposure / segmentation break
"""

from __future__ import annotations

from dataclasses import dataclass, field

REACHABLE = "reachable"
BLOCKED = "blocked"

OK = "OK"
MISSING_REACHABILITY = "MISSING_REACHABILITY"
SEGMENTATION_VIOLATION = "SEGMENTATION_VIOLATION"


@dataclass
class Vantage:
    """A point we probe from — typically a scanner appliance's network location.

    For remote probing, a vantage also carries how to reach it:
      * agent_url -- base URL of the probe agent running on/near the scanner (agent transport)
      * ssh_host  -- [user@]host to SSH into and probe from (agentless ssh transport)
    """
    name: str
    region: str = ""
    agent_url: str = ""
    ssh_host: str = ""


@dataclass
class Target:
    name: str
    host: str
    ports: list = field(default_factory=list)     # ports the scanner needs open
    expected: str = REACHABLE                       # reachable | blocked
    scope: list = field(default_factory=list)       # vantage names or regions; empty = all


@dataclass
class Cell:
    vantage: str
    target: str
    expected: str
    observed: str
    open_ports: list
    closed_ports: list
    status: str


def observed_state(open_ports: list, required: list) -> str:
    """Reachable only if EVERY required port is open (a scanner needs all of them)."""
    return REACHABLE if set(open_ports) >= set(required) else BLOCKED


def status_for(expected: str, observed: str) -> str:
    if expected == observed:
        return OK
    if expected == REACHABLE and observed == BLOCKED:
        return MISSING_REACHABILITY
    return SEGMENTATION_VIOLATION


def in_scope(target: Target, vantage: Vantage) -> bool:
    if not target.scope:
        return True
    return vantage.name in target.scope or (bool(vantage.region) and vantage.region in target.scope)
