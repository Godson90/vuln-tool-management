# Reachability Layer

Validates that scanners can actually reach what they're supposed to — and *can't* reach what
they shouldn't. A scanner that can't reach a subnet is a silent coverage blind spot; a scanner
that reaches an isolated segment is a segmentation break. This layer catches both.

Neutral (no Qualys/Tenable imports). It reads a vantages+targets definition and builds a
matrix by probing each in-scope pair.

```
vantages (scanner network locations)  ─┐
targets  (subnets/ports + expectation) ─┼─▶ build_matrix ─▶ cells ─▶ gaps()
prober   (TCP connect / remote agent)  ─┘
```

## Two-way check
| Status | Meaning | Action |
|---|---|---|
| `OK` | observed matches expectation | none |
| `MISSING_REACHABILITY` | expected reachable, observed blocked | firewall/route gap — scanner blind spot |
| `SEGMENTATION_VIOLATION` | expected blocked, observed reachable | unexpected exposure — segmentation break |

## Run
```bash
cd reachability
python check_reachability.py --config reachability.yaml   # exit 1 on any gap
```

A target is **reachable** from a vantage only if **every** required port is open — a scanner
needs all of them, so a partially-open target is treated as blocked and its closed ports are
reported.

## Probing from the right place — transports
A scanner's reachability must be measured **from the scanner's vantage point**, not from
wherever this tool runs. `build_matrix` takes a `prober_for(vantage)` factory; pick a
transport with `--transport`:

| Transport | Probe runs from | Vantage needs | Notes |
|---|---|---|---|
| `local` | this host | — | simple default; not the scanner's view |
| `agent` | the scanner (probe agent) | `agent_url` | deploy `probe_agent.py` per vantage |
| `ssh`   | the scanner (over SSH) | `ssh_host` | agentless; runs a portable socket check |

```bash
python check_reachability.py --config reachability.yaml --transport agent --agent-token "$PROBE_AGENT_TOKEN"
python check_reachability.py --config reachability.yaml --transport ssh
```

A remote transport returns "blocked" if the **vantage itself** is unreachable — deliberate:
if we can't ask the scanner, we can't confirm its coverage, and that's a gap worth seeing.

Two side outputs feed downstream layers:
- `--emit-gaps gaps.jsonl` — blind spots / segmentation breaks → `remediation/route_reachability.py`
- `--emit-world world.yaml` — a live coverage model → `gameday/run_gameday.py`

## The probe agent
`probe_agent.py` is a dependency-free (stdlib) HTTP service you deploy to each scanner
subnet. It performs a local TCP connect and returns the result:

```
GET /health                         -> {"status":"ok"}
GET /probe?host=H&port=P&timeout=T  -> {"host":H,"port":P,"open":true|false}
```

Safety controls (it's a control-plane service, so it's locked down):
- **Token auth** — `X-Probe-Token` header, constant-time compare; no token → 401.
- **Target allowlist** — `--allow <CIDR>` (repeatable); off-list targets → 403, so the
  agent can never be turned into an open port scanner.
- Bind to a management interface and firewall the port to the reachability controller.

**Deploy** with `deploy/deploy_agent.yml` (Ansible) — installs the agent under a dedicated
`probeagent` user, writes the token/allowlist to a root-only env file, and runs it under
the hardened `deploy/probe-agent.service` systemd unit. Token comes from Ansible Vault.

`SimulatedProber` (offline, deterministic) powers the matrix tests; `test_remote.py` spins
up a real agent in-process to test auth, the allowlist, and open/closed probing end to end.
