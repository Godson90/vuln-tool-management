"""Reachability probe agent — deploy one to each scanner vantage.

A tiny, dependency-free HTTP service (stdlib only) that performs a TCP connect *from the
host it runs on* and returns the result. Deployed to each scanner subnet, it lets the
central reachability tool measure connectivity from the scanner's real vantage point
instead of from wherever the tool happens to run.

    GET /health                         -> {"status":"ok"}
    GET /probe?host=H&port=P&timeout=T  -> {"host":H,"port":P,"open":true|false}

Safety:
  * Token auth via the `X-Probe-Token` header (constant-time compare). Without the right
    token every /probe returns 401.
  * Optional target allowlist (CIDRs). With an allowlist set, the agent refuses to probe
    anything outside it (403) so it can never be turned into an open port-scanning pivot.
  * Bind to a management interface and firewall the port to the reachability controller.

Run on a scanner:
    python3 probe_agent.py --host 0.0.0.0 --port 8891 \
        --token "$PROBE_AGENT_TOKEN" --allow 10.0.0.0/8 --allow 203.0.113.0/24
"""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


def tcp_open(host: str, port: int, timeout: float) -> bool:
    s = socket.socket()
    s.settimeout(timeout)
    try:
        return s.connect_ex((host, port)) == 0
    except OSError:
        return False
    finally:
        s.close()


def target_allowed(host: str, allow: list) -> bool:
    """True if `host` resolves into any allowed network. Empty allow = allow all."""
    if not allow:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            ip = ipaddress.ip_address(socket.gethostbyname(host))
        except OSError:
            return False
    return any(ip in net for net in allow)


class _Handler(BaseHTTPRequestHandler):
    server_version = "probe-agent/1.0"

    def _send(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 (stdlib naming)
        u = urlparse(self.path)
        if u.path == "/health":
            return self._send(200, {"status": "ok"})
        if u.path != "/probe":
            return self._send(404, {"error": "not found"})

        token = getattr(self.server, "token", "")
        if token and not hmac.compare_digest(self.headers.get("X-Probe-Token", ""), token):
            return self._send(401, {"error": "unauthorized"})

        q = parse_qs(u.query)
        host = q.get("host", [""])[0]
        try:
            port = int(q.get("port", ["0"])[0])
            timeout = float(q.get("timeout", ["2.0"])[0])
        except ValueError:
            return self._send(400, {"error": "port and timeout must be numeric"})
        if not host or not (0 < port < 65536):
            return self._send(400, {"error": "host and valid port required"})

        if not target_allowed(host, getattr(self.server, "allow", [])):
            return self._send(403, {"error": "target not in allowlist"})

        return self._send(200, {"host": host, "port": port, "open": tcp_open(host, port, timeout)})

    def log_message(self, *args) -> None:  # keep the agent quiet
        return


class ProbeServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, token: str = "", allow: list | None = None) -> None:
        super().__init__(address, _Handler)
        self.token = token
        self.allow = allow or []


def make_server(host: str, port: int, token: str = "", allow: list | None = None) -> ProbeServer:
    nets = [ipaddress.ip_network(a, strict=False) for a in (allow or [])]
    return ProbeServer((host, port), token=token, allow=nets)


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reachability probe agent")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8891)
    parser.add_argument("--token", default="", help="shared secret required in X-Probe-Token")
    parser.add_argument("--allow", action="append", default=[], help="allowed target CIDR (repeatable)")
    args = parser.parse_args(argv)

    server = make_server(args.host, args.port, args.token, args.allow)
    print(f"probe-agent listening on {args.host}:{args.port} "
          f"(auth={'on' if args.token else 'OFF'}, allowlist={args.allow or 'any'})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
