# Airflow Deployment

`dags/vuln_scan_pipeline.py` runs the whole daily pipeline. It encodes **ordering only** —
every step calls a `make` target, so command logic stays in the top-level `Makefile`.

## Install
1. Deploy the repo to the Airflow workers (e.g. `/opt/vuln-scan`) and `make install` there.
2. Copy `dags/vuln_scan_pipeline.py` into your `$AIRFLOW_HOME/dags/` (or point `dags_folder`
   at this directory).
3. Ensure `make`, `python3`, and Chrome (only for `runbook-pdf`) are on the workers.

## Configure (Airflow Variables)
| Variable | Default | Purpose |
|---|---|---|
| `vuln_scan_repo_dir` | `/opt/vuln-scan` | Repo checkout on the worker |
| `vuln_scan_out_dir` | `<repo>/artifacts` | Where pipeline outputs land |
| `vuln_scan_transport` | `agent` | Reachability transport (`local`/`agent`/`ssh`) |
| `vuln_scan_assignment_group` | `NetworkSecurity` | ServiceNow assignment group |
| `vuln_scan_create_tickets` | `false` | `true` opens real ServiceNow tickets; else dry run |

## Secrets
Inject `QUALYS_*`, `TENABLE_*`, `SNOW_*`, and `PROBE_AGENT_TOKEN` into the **worker
environment** from your secrets backend (Vault provider, `AIRFLOW__SECRETS__*`, or a
container secret). Never put them in the DAG or in Variables.

## Schedule & flow
Runs daily at 02:00 (`schedule="0 2 * * *"`), one active run at a time.

```
refresh_intel ─┐
qualys_findings ─┬─► correlate
                 ├─► qualys_triage ─┐
tenable_findings ┴─► tenable_triage ┴─► remediate      (ServiceNow change requests)
reachability ─► gameday ─► route_gaps                   (ServiceNow incidents)
qualys_health / tenable_health   (standalone; failure alerts, never blocks)
```

`route_gaps` uses `TriggerRule.ALL_DONE` — a failed game-day is exactly when you want the
blind-spot incident opened, so routing runs regardless of the drill's exit code.

## Safety
Ticket creation is **dry-run by default**. Flip `vuln_scan_create_tickets=true` only after
you've validated the ServiceNow field mapping in a pilot run (see the production runbook).
