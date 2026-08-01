# Production Runbook — Scanner Fleet Automation

**Audience:** the engineer(s) deploying and operating this toolkit in production.
**Scope:** everything in this repo — the `qualys/` and `tenable/` codebases and the neutral
`correlation/`, `remediation/`, `reachability/`, and `gameday/` layers.

> **Golden rule:** nothing in this repo contains a real secret or a real environment value.
> Every value in a `*.example.*` file, every `change-me`, every `vault_*` reference, and
> every RFC-5737 documentation IP (`10.x`, `192.0.2.x`, `198.51.100.x`, `203.0.113.x`) is a
> placeholder. Section 4 is the complete list of what to replace.

---

## 1. Contents
1. Architecture at a glance
2. Prerequisites
3. Service accounts & least-privilege permissions
4. **Placeholder replacement inventory** (the master checklist)
5. Secrets management
6. Step-by-step setup & first run (per component)
7. Scheduling & deployment
8. Security hardening checklist
9. Go-live checklist
10. Operations & cadences
11. Appendix — command quick reference, exit codes, data contracts

---

## 2. Architecture at a glance

```
Qualys API 2.0 ─▶ qualys/ ─┬─▶ fleet health ──▶ alerting
                           ├─▶ findings ──▶ qualys_findings.jsonl ─┐
                           ├─▶ triage ──▶ qualys_candidates.jsonl ─┼─┐
                           └─▶ orchestration (profiles/scheduler)  │ │
Tenable.io API ─▶ tenable/ ─┬▶ fleet health ──▶ alerting           │ │
                            ├▶ findings ─▶ tenable_findings.jsonl ─┤ │
                            ├▶ triage ─▶ tenable_candidates.jsonl ─┼─┤
                            └▶ orchestration (profiles/scheduler)  │ │
                                                                   ▼ ▼
                            correlation/ (coverage+dedup) ◀────────┘ │
                            remediation/  (projects ─▶ ServiceNow CM) ◀
reachability/ (matrix) ─▶ gaps.jsonl ─┐
gameday/ (outage sim)  ─▶ gaps.jsonl ─┴─▶ remediation/route_reachability ─▶ ServiceNow incident
```

**Design invariant:** `qualys/` and `tenable/` never import each other. The neutral layers
consume the JSONL each emits. Keep it that way — it's what bounds blast radius.

---

## 3. Prerequisites

| Requirement | Detail |
|---|---|
| Python | 3.12+ (uses `zoneinfo`, `X | Y` typing). One venv per codebase. |
| OS for scheduler host | Linux; outbound 443 to the Qualys platform + `cloud.tenable.com`. |
| Terraform | ≥ 1.6, with the provider for your hypervisor/cloud (example uses vSphere). |
| Ansible | ≥ 2.15, with `ansible-vault` for secrets. |
| Secrets manager | HashiCorp Vault / AWS Secrets Manager / Azure Key Vault. |
| CI | GitHub Actions (workflows included) or equivalent; branch protection enabled. |
| ServiceNow | Table API reachable; integration user (section 3). |
| Network | Scheduler host → both platforms; probe agents → their scan targets; controller → probe agents. |

Install per codebase:
```bash
cd qualys   && python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
cd ../tenable && python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
```
Neutral layers need only `pip install pytest PyYAML requests`.

---

## 4. Service accounts & least-privilege permissions

Create **dedicated, non-human** accounts. Never reuse a person's credentials.

| System | Account | Minimum privileges | Extra hardening |
|---|---|---|---|
| **Qualys** | `svc_vm_automation` | API access enabled; VM scan + asset + option-profile + report modules only. Not a full Manager unless required for appliance ops. | Restrict API by source-IP allowlist (Qualys > Security). Rotate password. |
| **Tenable.io** | service account | Role scoped to Scan Manager / custom with scan + export + policy + scanner read. | Generate API keys under the service account, not a person. Rotate keys. |
| **ServiceNow** | integration user | Roles to create `change_request` + `incident` and read `sys_user_group` only (avoid full `itil` if a scoped role exists). | IP-restrict, disable UI login, audit its activity. |
| **SSH (ssh transport)** | `scanuser` on each scanner | Only what's needed to run `python3 -c` for a socket check. Prefer the probe **agent** over SSH to avoid interactive credentials entirely. | Key-based, `BatchMode`, forced-command/rbash if possible. |
| **Cloud inventory** | read-only | AWS Config / Resource Groups read; Azure Resource Graph *Reader*; GCP Cloud Asset *Viewer*. | Per-account, read-only. |

---

## 5. Placeholder replacement inventory (master checklist)

Replace **every** row before production. Grouped by type.

### 5a. Secrets → environment / Vault (NEVER commit)
| Env var | Appears in | Replace with |
|---|---|---|
| `QUALYS_BASE_URL` | `qualys/.env.example` (`…qg1…`) | Your platform URL (Qualys UI → Help → About) |
| `QUALYS_USERNAME` / `QUALYS_PASSWORD` | `qualys/.env.example` (`change-me`) | Service-account creds from Vault |
| `TENABLE_BASE_URL` | `tenable/.env.example` | `https://cloud.tenable.com` (or your FedRAMP host) |
| `TENABLE_ACCESS_KEY` / `TENABLE_SECRET_KEY` | `tenable/.env.example` (`change-me`) | Service-account API keys from Vault |
| `SNOW_INSTANCE` / `SNOW_USER` / `SNOW_PASSWORD` | `remediation/servicenow.py` (`dev12345`) | Prod instance + integration user |
| `PROBE_AGENT_TOKEN` | reachability agent/env | A generated high-entropy secret (e.g. `openssl rand -hex 32`) |

### 5b. Platform config values
| Placeholder | File | Replace with |
|---|---|---|
| `option_profiles: 1234567/1234568/1234569` | `qualys/config/config.example.yaml` | Real Qualys option-profile IDs |
| `policies: "policy-uuid-here"` (×3) | `tenable/config/config.example.yaml` | Real Tenable policy UUIDs |
| `regions.*.asset_group` / `network` / `scan_window` / `timezone` | both `config.example.yaml` | Real asset groups, Tenable networks, off-hours windows |
| profile bodies | `*/config/profiles/*.yaml` | Tune scan intensity/ports/auth to your standards |
| Copy `config.example.yaml` → `config.yaml` | both codebases | `config.yaml` is gitignored |

### 5c. Agent packaging & IaC
| Placeholder | File | Replace with |
|---|---|---|
| `vault_qualys_activation_id` / `vault_qualys_customer_id` | `qualys/iac/ansible/cloud-agent-deploy/playbook.yml` | Ansible-Vault values |
| `vault_tenable_linking_key` | `tenable/iac/ansible/nessus-agent-deploy/playbook.yml` | Ansible-Vault value |
| `agent_pkg_url: https://artifactory.internal/…` | both agent playbooks | Your internal artifact repo URL |
| `var.personalization_code` / `var.linking_key` | Terraform `main.tf` (both) | Injected from Vault at plan time |
| provider block + `data` blocks (cluster/datastore/network) | Terraform `main.tf` (both) | Your hypervisor/cloud + environment resources |
| image names `qualys-virtual-scanner-ova` / `nessus-scanner-ova`; CPU/mem | Terraform `main.tf` | Your golden image + sizing |
| `TODO: sign manifest, push to Artifactory, commit manifest.json` | `*/packaging/linux/*.sh` | Implement signing + publish + manifest commit |

### 5d. Reachability & game-day
| Placeholder | File | Replace with |
|---|---|---|
| `agent_url: http://10.x:8891`, `ssh_host: scanuser@10.x` | `reachability/reachability.example.yaml` | Real scanner vantage addresses |
| `targets: host/ports/scope` | same | Real segments the scanners must (not) reach |
| `vault_probe_agent_token`, `scanner_allow_cidrs`, `bind_port 8891` | `reachability/deploy/deploy_agent.yml` | Vault token, per-scanner allowlist, port |
| `world.example.yaml` coverage model | `gameday/` | Generate from a live reachability run |

### 5e. Policy thresholds (tune to your risk appetite)
| Setting | File | Default |
|---|---|---|
| `epss_threshold` / `qds_threshold` / `business_acs_threshold` | `qualys/src/qualys_vm/triage.py` | 0.5 / 70 / 4 |
| `epss_threshold` / `vpr_threshold` / `business_acr_threshold` | `tenable/src/tenable_vm/triage.py` | 0.5 / 7.0 / 7 |
| `_PRIORITY_MAP` / `_RISK_MAP` / `_TYPE_MAP` / `_INCIDENT_SEV` | `remediation/servicenow.py` | OOB ServiceNow values — **many instances customize these** |
| assignment-group names (`web-platform`, `NetworkSecurity`, …) | triage output / router `--group` | Your real CMDB owner groups |

### 5f. External data you must supply
| Input | Used by | Source |
|---|---|---|
| CMDB asset context (`--context cmdb.json`) | triage (both) | Export from CMDB: `ip/host → {internet_facing, business_critical, owner_group}` |
| CISA KEV cache (`--kev kev.json`) | triage / threatintel | Refresh from CISA (or `--refresh-intel` if egress allowed) |
| EPSS cache (`--epss epss.json`) | triage / threatintel | Refresh from FIRST EPSS API |

---

## 6. Step-by-step setup & first run

Do this in a **non-production / pilot** scope first (one region, read-only actions).

### 6.1 Qualys codebase
```bash
cd qualys && . .venv/bin/activate
cp .env.example .env && cp config/config.example.yaml config/config.yaml   # fill both (§5)
set -a; source .env; set +a
export PYTHONPATH=src

python -m qualys_vm.fleet.health_monitor --format table          # read-only: fleet health
python -m qualys_vm.findings.export_findings --out qualys_findings.jsonl
python -m qualys_vm.orchestration.profiles --config config/config.yaml   # profile drift (read-only)
python -m qualys_vm.triage --out qualys_candidates.jsonl --context cmdb.json --kev kev.json
```
Only run the scheduler once windows/profiles are verified:
```bash
python -m qualys_vm.orchestration.scheduler --profile standard_vm   # launches scans (writes!)
```

### 6.2 Tenable codebase — mirror of the above
```bash
cd tenable && . .venv/bin/activate
cp .env.example .env && cp config/config.example.yaml config/config.yaml
set -a; source .env; set +a; export PYTHONPATH=src
python -m tenable_vm.fleet.health_monitor --format table
python -m tenable_vm.findings.export_findings --out tenable_findings.jsonl
python -m tenable_vm.orchestration.profiles
python -m tenable_vm.triage --out tenable_candidates.jsonl --context cmdb.json --kev kev.json
```

### 6.3 Correlation (coverage + dedup)
```bash
cd correlation
python normalize_and_correlate.py ../qualys/qualys_findings.jsonl ../tenable/tenable_findings.jsonl --out correlated.jsonl
```

### 6.4 Remediation (triage → projects → ServiceNow CM)
```bash
cd remediation
python build_projects.py ../qualys/qualys_candidates.jsonl ../tenable/tenable_candidates.jsonl
python build_projects.py *_candidates.jsonl --servicenow            # DRY RUN — review payloads
export SNOW_INSTANCE=… SNOW_USER=… SNOW_PASSWORD=…
python build_projects.py *_candidates.jsonl --servicenow --create   # opens real changes
```
> **Validate the ServiceNow field mapping first** (§5e). Confirm `priority`/`risk`/`type`
> and assignment-group names match your instance before `--create`.

### 6.5 Reachability (deploy agents, run matrix, route gaps)
```bash
# Deploy one probe agent per scanner vantage (token from Vault, allowlist per scanner):
ansible-playbook reachability/deploy/deploy_agent.yml -e @vault.yml

cd reachability
cp reachability.example.yaml reachability.yaml   # fill vantages/targets (§5d)
export PROBE_AGENT_TOKEN=…
python check_reachability.py --config reachability.yaml --transport agent --emit-gaps gaps.jsonl
cd ../remediation && python route_reachability.py ../reachability/gaps.jsonl --group NetworkSecurity   # dry run
```

### 6.6 Game-day (coverage exercise)
```bash
# 1) generate the coverage model from a LIVE reachability run (keeps the drill realistic):
python reachability/check_reachability.py --config reachability/reachability.yaml \
    --transport agent --emit-world gameday/world.yaml

# 2) run the exercise; exit 1 if any single-scanner outage uncovers a target:
cd gameday
python run_gameday.py --world world.yaml --emit-gaps coverage_gaps.jsonl
cd ../remediation && python route_reachability.py ../gameday/coverage_gaps.jsonl --group NetworkSecurity
```

---

## 7. Scheduling & deployment

| Job | Cadence | How |
|---|---|---|
| Fleet health monitor (both) | every 5–15 min | cron / CI / Airflow; non-zero exit → page |
| Profile drift check (both) | on PR + hourly | CI (`qualys-ci`/`tenable-ci`) + scheduled |
| Scan scheduler (both) | hourly | cron; no-op outside region window unless `--force` |
| Findings + triage + correlation | daily (post-scan) | Airflow DAG chaining the steps |
| Remediation → ServiceNow | daily | after triage; `--create` behind approval |
| Reachability matrix | daily + on network change | `--transport agent`; `--emit-gaps` → router |
| Game-day | monthly + after fleet/segmentation change | CI job; exit code gates review |
| Probe agents | always-on | `deploy/probe-agent.service` (systemd) |

Refresh KEV/EPSS caches daily (a small job that writes `kev.json`/`epss.json`).

**Orchestration.** The top-level `Makefile` is the single source of truth for every step;
the Airflow DAG (`airflow/dags/vuln_scan_pipeline.py`) encodes ordering only and invokes the
same `make` targets. Run the whole chain with `make pipeline` (dry-run tickets) or
`make pipeline CREATE=--create`. For Airflow, see `airflow/README.md` — set the Variables,
inject secrets into the worker environment, and keep `vuln_scan_create_tickets=false` until
you've validated the ServiceNow field mapping. Standalone `qualys-health`/`tenable-health`
targets run as separate monitors (non-zero exit → page), independent of the pipeline.

---

## 8. Security hardening checklist

- [ ] All secrets in Vault; injected as env at runtime. `.env`, `config.yaml`, `*.jsonl` gitignored (already in `.gitignore`).
- [ ] No secrets in YAML/Terraform/Ansible. Terraform secret vars are `sensitive = true`; Ansible uses `ansible-vault` + `no_log: true`.
- [ ] TLS verification left **on** for every API call (the clients rely on `requests`' default verification — do not disable).
- [ ] Service accounts are least-privilege (§3), API access IP-restricted, keys/passwords on a rotation schedule.
- [ ] **Probe agent**: token auth on; target allowlist set per scanner; bound to a management interface; firewalled so only the reachability controller can reach its port; runs as the `probeagent` user under the hardened systemd unit.
- [ ] ServiceNow writes are **dry-run by default**; `--create` gated behind change-approval; integration user scoped to change/incident only.
- [ ] Terraform: remote encrypted state backend; `prevent_destroy` on live scanners; plans reviewed before apply.
- [ ] Branch protection: PR review + green CI required to merge; production changes follow change management.
- [ ] AI governance enforced: `ai/governance.py` gates every AI-assisted step (redact → validate → audit); only enterprise-authorized AI endpoints; human sign-off before AI output informs a decision or reaches an auditor.
- [ ] Output data (`*_findings.jsonl`, `*_candidates.jsonl`) treated as sensitive: access-controlled, encrypted at rest, retention policy set.
- [ ] Automation-account activity logged to the SIEM and monitored.

---

## 9. Go-live checklist

**Pre-flight**
- [ ] §5 placeholder inventory 100% complete; `grep -rn "change-me\|policy-uuid-here\|artifactory.internal\|1234567" .` returns nothing outside `*.example.*`.
- [ ] All 6 test suites green (`pytest` in each layer — 58 tests).
- [ ] Service accounts created and permission-tested (read-only calls succeed).
- [ ] Secrets in Vault; a fresh checkout + env injection runs the read-only commands.

**Pilot (one region, read-only)**
- [ ] Health monitor returns real appliances/scanners.
- [ ] Findings export + correlation produce sane coverage numbers.
- [ ] Triage output reviewed by a human; P1/P2/P3 tiers look right for known assets.
- [ ] ServiceNow `--servicenow` **dry run** payloads validated against the instance.

**Cutover**
- [ ] Enable schedulers per §7, region by region.
- [ ] Enable `--create` for ServiceNow after approval.
- [ ] Deploy probe agents fleet-wide; reachability matrix clean or gaps ticketed.

**Validation & rollback**
- [ ] Dashboards show fleet uptime, coverage %, gap counts.
- [ ] First game-day passes (or SPOFs are ticketed and owned).
- [ ] Rollback = disable the scheduler/CI jobs; read-only jobs and IaC state are safe to leave running.

---

## 10. Operations & cadences

- **Alerting:** wire each monitor's non-zero exit to your pager (fleet health, drift, reachability, game-day).
- **Dashboards:** fleet availability, scan coverage %, unmanaged-asset count, MTTR-scanner, finding freshness, config-as-code %, audit-evidence automation % (see the roadmap KPIs).
- **Runbooks:** `qualys/runbooks/` and `tenable/runbooks/` cover scanner-failure recovery.
- **Reviews:** monthly game-day; quarterly permission/key rotation; profile-as-code reviewed on every change via CI drift check.

---

## 11. Appendix

### Command quick reference
| Action | Command |
|---|---|
| Qualys fleet health | `python -m qualys_vm.fleet.health_monitor` |
| Tenable fleet health | `python -m tenable_vm.fleet.health_monitor` |
| Profile drift (Q/T) | `python -m {qualys_vm,tenable_vm}.orchestration.profiles` |
| Region scans (Q/T) | `python -m {qualys_vm,tenable_vm}.orchestration.scheduler --profile/--policy …` |
| Triage (Q/T) | `python -m {qualys_vm,tenable_vm}.triage --context cmdb.json --kev kev.json` |
| Correlate | `python correlation/normalize_and_correlate.py *_findings.jsonl` |
| Build/route CM | `python remediation/build_projects.py *_candidates.jsonl --servicenow [--create]` |
| Reachability | `python reachability/check_reachability.py --transport agent --emit-gaps gaps.jsonl` |
| Route gaps → incident | `python remediation/route_reachability.py gaps.jsonl [--create]` |
| Game-day | `python gameday/run_gameday.py --world world.yaml` |

### Exit codes
`0` = success / expectations met. `1` = actionable condition (unhealthy scanner, drift,
reachability gap, failed game-day) — CI/alerting should treat non-zero as a failure.

### Data contracts (the seams — keep stable)
- **Finding JSONL** (findings export → correlation): see `remediation/models.py` docstring.
- **Remediation-candidate JSONL** (triage → remediation): see `remediation/README.md`.
- **Operational-gap JSONL** (reachability/game-day → router): `source, type, target, host, detail, severity`.
