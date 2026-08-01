# vuln-scan — Global Scanner Fleet Automation

Automation for operating an enterprise vulnerability-scanning program across APAC, EMEA,
and North American data centers on **Qualys** and **Tenable**.

The two platforms are kept as **separate, independent codebases**. They share no code —
only a data contract (the normalized finding JSONL) that the `correlation/` layer consumes.

```
vuln-scan/
├── qualys/          # Qualys codebase — client, fleet health, findings, orchestration, triage, packaging, IaC, CI
├── tenable/         # Tenable codebase — same shape, fully independent
├── correlation/     # neutral seam: reads both codebases' output files, no cross-imports
├── remediation/     # neutral: triaged candidates -> projects -> ServiceNow CM; gaps -> incidents
├── reachability/    # neutral: scanner-vantage reachability matrix + deployable probe agent
├── gameday/         # neutral: scanner-outage coverage exercise (continuity)
└── docs/            # roadmap, plan, and PRODUCTION-RUNBOOK.md
```

**Tests:** 59 unit tests across the six layers. Run per codebase: `cd qualys && pytest -q`
(same for `tenable`, `remediation`, `reachability`, `correlation`, `gameday`), or `make test`.
CI (`.github/workflows/`): `ci` (make test + gitleaks secret scan), plus path-scoped
`qualys-ci`, `tenable-ci`, `neutral-ci`. Local hooks: `pip install pre-commit && pre-commit
install` (ruff + ruff-format + gitleaks, config in `.pre-commit-config.yaml`).

**Deploying to production?** Start with **[docs/PRODUCTION-RUNBOOK.md](docs/PRODUCTION-RUNBOOK.md)** —
it lists every placeholder to replace, service-account permissions, the security-hardening
checklist, and a go-live checklist.

## Run the pipeline
The top-level `Makefile` is the single source of truth for every step; the Airflow DAG
(`airflow/dags/vuln_scan_pipeline.py`) just calls the same targets on a daily schedule.

```bash
make help                       # list all targets
make install                    # create .venv + install deps
make test                       # run all 59 unit tests
make pipeline                   # full chain (dry-run tickets)
make pipeline CREATE=--create   # full chain, opens real ServiceNow tickets
make runbook-pdf                # regenerate docs/PRODUCTION-RUNBOOK.pdf
```
Live steps need creds in the environment + `config/config.yaml` per codebase (see the
runbook). The `reachability → gameday → route-gaps` branch runs with no creds.

## Why separate codebases
- **Blast radius** — a change, dependency bump, or outage in one platform's tooling can't
  break the other.
- **Ownership & release cadence** — each can be versioned, tested, and deployed on its own
  pipeline (`qualys-ci`, `tenable-ci`).
- **Honest correlation** — cross-platform coverage analysis works off each platform's
  emitted data, never a shared in-memory model, so the coverage math reflects reality.

## What's automated (maps to the role)
| Capability | Where |
|---|---|
| Scanner fleet health + failure alerting | `*/src/*/fleet/health_monitor.py` + `*/runbooks/` |
| Scanner provisioning (IaC) | `*/iac/terraform/` |
| Agent packaging + manifest version control (Linux/Windows) | `*/packaging/` + `*/iac/ansible/` |
| Region-aware scan orchestration + profile-as-code drift | `*/src/*/orchestration/` |
| Findings export + normalization | `*/src/*/findings/export_findings.py` |
| Coverage + correlation across managed/unmanaged assets | `correlation/` |
| Triage (High/Critical + exploitable + exposed) → remediation projects → ServiceNow CM | `*/src/*/triage.py` + `remediation/` |
| Scan reachability matrix (blind spots + segmentation violations) + probe agent | `reachability/` |
| Continuity game-day (scanner-outage coverage exercise) → ServiceNow incident | `gameday/` + `remediation/route_reachability.py` |
| Enterprise-authorized AI with validation + data-handling gates | `*/src/*/ai/governance.py` |
| Change management / CI / IaC discipline | `*/.github/workflows/ci.yml` |

## Start here
1. `qualys/README.md` and `tenable/README.md` — set up and run each codebase.
2. `correlation/README.md` — the shared finding contract + coverage report.
3. `docs/` — the phased roadmap and the responsibility→automation map.
