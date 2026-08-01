"""Tests for remote probing: the agent, the agent client, and the SSH prober.

The agent tests spin up a real probe_agent in-process on localhost (stdlib http.server) and
probe genuinely open/closed local ports — no mocking of the network path, no external deps.
"""

import socket
import threading

import pytest

from models import Vantage
from probe_agent import make_server, target_allowed
from remote import (
    RemoteAgentProber,
    SSHProber,
    agent_prober_factory,
    ssh_prober_factory,
)

TOKEN = "s3cret-token"


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture
def agent():
    """Run a token-protected agent, allowlisting only loopback, on an ephemeral port."""
    server = make_server("127.0.0.1", 0, token=TOKEN, allow=["127.0.0.0/8"])
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}", port
    server.shutdown()


def test_agent_probes_open_port(agent):
    url, agent_port = agent
    prober = RemoteAgentProber(url, token=TOKEN)
    # The agent's own listening port is guaranteed open while the server runs.
    assert prober.probe("127.0.0.1", agent_port) is True


def test_agent_probes_closed_port(agent):
    url, _ = agent
    prober = RemoteAgentProber(url, token=TOKEN)
    assert prober.probe("127.0.0.1", _free_port()) is False


def test_agent_rejects_bad_token(agent):
    url, agent_port = agent
    prober = RemoteAgentProber(url, token="wrong")
    # 401 from the agent surfaces as "not reachable" from the client's perspective.
    assert prober.probe("127.0.0.1", agent_port) is False


def test_agent_enforces_allowlist(agent):
    # 8.8.8.8 is outside the 127.0.0.0/8 allowlist -> 403 before any connect -> False.
    url, _ = agent
    prober = RemoteAgentProber(url, token=TOKEN)
    assert prober.probe("8.8.8.8", 53) is False


def test_agent_unreachable_returns_false():
    prober = RemoteAgentProber("http://127.0.0.1:%d" % _free_port(), token=TOKEN, timeout=0.5)
    assert prober.probe("127.0.0.1", 80) is False


def test_target_allowed_logic():
    import ipaddress
    nets = [ipaddress.ip_network("10.0.0.0/8")]
    assert target_allowed("10.1.2.3", nets) is True
    assert target_allowed("8.8.8.8", nets) is False
    assert target_allowed("anything", []) is True  # empty allowlist = allow all


# ---- SSH prober (agentless) ----------------------------------------------
def test_ssh_prober_builds_safe_argv():
    p = SSHProber("scanuser@10.0.0.5", timeout=1.5)
    argv = p.build_argv("10.20.0.10", 1433)
    assert argv[0] == "ssh" and "scanuser@10.0.0.5" in argv
    assert "BatchMode=yes" in argv
    # host/port/timeout are trailing argv, not interpolated into the remote code.
    assert argv[-3:] == ["10.20.0.10", "1433", "1.5"]
    assert "python3" in argv and "-c" in argv


def test_ssh_prober_uses_exit_code():
    p_open = SSHProber("h", runner=lambda argv: 0)
    p_closed = SSHProber("h", runner=lambda argv: 1)
    assert p_open.probe("10.0.0.1", 22) is True
    assert p_closed.probe("10.0.0.1", 22) is False


# ---- factories ------------------------------------------------------------
def test_agent_factory_builds_prober_and_validates():
    make = agent_prober_factory(token=TOKEN)
    prober = make(Vantage("apac", "apac", agent_url="http://10.10.1.5:8891"))
    assert isinstance(prober, RemoteAgentProber) and prober.token == TOKEN
    with pytest.raises(ValueError):
        make(Vantage("noaddr", "apac"))


def test_ssh_factory_builds_prober_and_validates():
    make = ssh_prober_factory()
    prober = make(Vantage("emea", "emea", ssh_host="u@host"))
    assert isinstance(prober, SSHProber) and prober.ssh_host == "u@host"
    with pytest.raises(ValueError):
        make(Vantage("noaddr", "emea"))
