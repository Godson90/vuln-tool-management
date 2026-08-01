"""Remote probers: run the TCP probe from a scanner's vantage point, not locally.

Two transports, both plugging into `build_matrix(..., prober_for)` via a factory:

  * RemoteAgentProber -- calls a probe_agent deployed on/near the scanner (HTTP, stdlib).
  * SSHProber         -- agentless; SSHes to the vantage and runs a portable socket check.

Both return False when the vantage itself is unreachable. That is deliberate: if we can't
reach the scanner to ask, we cannot confirm the scanner can reach the target — which is
itself a coverage problem worth surfacing as a gap.
"""

from __future__ import annotations

import json
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable

from models import Vantage
from prober import Prober

# Portable remote check: exit 0 if the TCP connect succeeds. Host/port/timeout are passed
# as argv (not string-interpolated into the code) so a target value can't inject shell/py.
_REMOTE_PY = (
    "import socket,sys;"
    "s=socket.socket();s.settimeout(float(sys.argv[3]));"
    "r=s.connect_ex((sys.argv[1],int(sys.argv[2])));s.close();"
    "sys.exit(0 if r==0 else 1)"
)


class RemoteAgentProber:
    def __init__(self, agent_url: str, token: str = "", timeout: float = 5.0) -> None:
        self.agent_url = agent_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def probe(self, host: str, port: int) -> bool:
        query = urllib.parse.urlencode({"host": host, "port": port, "timeout": self.timeout})
        req = urllib.request.Request(f"{self.agent_url}/probe?{query}")
        if self.token:
            req.add_header("X-Probe-Token", self.token)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout + 2) as resp:
                return bool(json.loads(resp.read().decode()).get("open", False))
        except (urllib.error.URLError, OSError, ValueError):
            return False  # agent unreachable / auth failure -> treat as blocked


def _subprocess_runner(argv: list) -> int:
    try:
        return subprocess.run(argv, capture_output=True, timeout=30).returncode
    except (subprocess.SubprocessError, OSError):
        return 1


class SSHProber:
    def __init__(
        self,
        ssh_host: str,
        timeout: float = 2.0,
        *,
        connect_timeout: int = 5,
        runner: Callable[[list], int] | None = None,
    ) -> None:
        self.ssh_host = ssh_host
        self.timeout = timeout
        self.connect_timeout = connect_timeout
        self.runner = runner or _subprocess_runner

    def build_argv(self, host: str, port: int) -> list:
        return [
            "ssh", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={self.connect_timeout}",
            self.ssh_host, "python3", "-c", _REMOTE_PY,
            host, str(port), str(self.timeout),
        ]

    def probe(self, host: str, port: int) -> bool:
        return self.runner(self.build_argv(host, port)) == 0


# ---- factories: Vantage -> Prober ----------------------------------------
def agent_prober_factory(token: str = "", timeout: float = 5.0):
    def make(v: Vantage) -> Prober:
        if not v.agent_url:
            raise ValueError(f"vantage '{v.name}' has no agent_url for agent transport")
        return RemoteAgentProber(v.agent_url, token, timeout)

    return make


def ssh_prober_factory(timeout: float = 2.0, runner: Callable[[list], int] | None = None):
    def make(v: Vantage) -> Prober:
        if not v.ssh_host:
            raise ValueError(f"vantage '{v.name}' has no ssh_host for ssh transport")
        return SSHProber(v.ssh_host, timeout, runner=runner)

    return make
