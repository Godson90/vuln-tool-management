"""Probers: how a single (host, port) reachability check is performed.

`TcpProber` runs a real TCP connect from the current host. In production you want the probe
to originate from each scanner's network vantage point, so the matrix builder takes a
*factory* — `prober_for(vantage)` — letting you return a remote-dispatch prober (SSH to the
scanner, a probe agent, or the vendor's own connectivity test) per vantage.

`SimulatedProber` is deterministic and network-free — used by the tests and for dry runs.
"""

from __future__ import annotations

import socket
from typing import Protocol


class Prober(Protocol):
    def probe(self, host: str, port: int) -> bool: ...


class TcpProber:
    def __init__(self, timeout: float = 2.0) -> None:
        self.timeout = timeout

    def probe(self, host: str, port: int) -> bool:
        try:
            with socket.create_connection((host, port), timeout=self.timeout):
                return True
        except (OSError, socket.timeout):
            return False


class SimulatedProber:
    """open_map maps (host, port) -> is_open. Missing entries are treated as closed."""

    def __init__(self, open_map: dict[tuple[str, int], bool]) -> None:
        self.open_map = open_map

    def probe(self, host: str, port: int) -> bool:
        return bool(self.open_map.get((host, port), False))


def local_prober_factory(timeout: float = 2.0):
    """Default factory: probe every vantage from the local host (documented limitation)."""
    shared = TcpProber(timeout)
    return lambda _vantage: shared
