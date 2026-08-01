"""Airflow DAG: daily scanner-fleet automation pipeline.

Runs the full chain by invoking the repo's Makefile targets, so the command logic stays in
exactly one place (the Makefile) and the DAG only encodes *ordering*.

Flow:
    refresh_intel ─┐
    qualys_findings ─┬─► correlate
                     ├─► qualys_triage ─┐
    tenable_findings ┴─► tenable_triage ┴─► remediate  (ServiceNow change requests)
    reachability ─► gameday ─► route_gaps               (ServiceNow incidents)
    qualys_health / tenable_health  (standalone monitors; failure alerts, never blocks)

Configuration (Airflow Variables, with env fallbacks):
    vuln_scan_repo_dir          path to the checked-out repo      (default /opt/vuln-scan)
    vuln_scan_out_dir           artifacts dir                     (default <repo>/artifacts)
    vuln_scan_transport         reachability transport            (default agent)
    vuln_scan_assignment_group  ServiceNow group                  (default NetworkSecurity)
    vuln_scan_create_tickets    "true" to actually open tickets   (default false = dry run)

Secrets (QUALYS_*, TENABLE_*, SNOW_*, PROBE_AGENT_TOKEN) must be present in the worker
environment — inject them from your secrets backend, never store them in the DAG.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta

from airflow import DAG
from airflow.models import Variable
from airflow.operators.bash import BashOperator
from airflow.utils.trigger_rule import TriggerRule

REPO = Variable.get("vuln_scan_repo_dir", default_var=os.environ.get("VULN_SCAN_REPO", "/opt/vuln-scan"))
OUT = Variable.get("vuln_scan_out_dir", default_var=f"{REPO}/artifacts")
TRANSPORT = Variable.get("vuln_scan_transport", default_var="agent")
GROUP = Variable.get("vuln_scan_assignment_group", default_var="NetworkSecurity")
CREATE = "--create" if Variable.get("vuln_scan_create_tickets", default_var="false").lower() == "true" else ""

DEFAULT_ARGS = {
    "retries": 2,
    "retry_delay": timedelta(minutes=5),
    "depends_on_past": False,
    "execution_timeout": timedelta(minutes=45),
}


def make(target: str) -> str:
    """Build a `make <target>` command with the pipeline's parameters."""
    return (
        f"cd {REPO} && make {target} "
        f"OUT='{OUT}' TRANSPORT='{TRANSPORT}' GROUP='{GROUP}' CREATE='{CREATE}' REFRESH=1"
    )


with DAG(
    dag_id="vuln_scan_pipeline",
    description="Daily Qualys+Tenable findings→triage→remediation and reachability→game-day",
    schedule="0 2 * * *",          # 02:00 daily
    start_date=datetime(2026, 1, 1),
    catchup=False,
    max_active_runs=1,
    default_args=DEFAULT_ARGS,
    tags=["vulnerability-management", "qualys", "tenable", "scanner-fleet"],
) as dag:

    # Standalone fleet-health monitors: they alert on failure but never block the pipeline.
    qualys_health = BashOperator(task_id="qualys_health", bash_command=make("qualys-health"))
    tenable_health = BashOperator(task_id="tenable_health", bash_command=make("tenable-health"))

    refresh_intel = BashOperator(task_id="refresh_intel", bash_command=make("refresh-intel"))

    qualys_findings = BashOperator(task_id="qualys_findings", bash_command=make("qualys-findings"))
    tenable_findings = BashOperator(task_id="tenable_findings", bash_command=make("tenable-findings"))

    correlate = BashOperator(task_id="correlate", bash_command=make("correlate"))

    qualys_triage = BashOperator(task_id="qualys_triage", bash_command=make("qualys-triage"))
    tenable_triage = BashOperator(task_id="tenable_triage", bash_command=make("tenable-triage"))

    remediate = BashOperator(task_id="remediate", bash_command=make("remediate"))

    reachability = BashOperator(task_id="reachability", bash_command=make("reachability"))
    gameday = BashOperator(task_id="gameday", bash_command=make("gameday"))
    # Route gaps even if game-day flags a failure (a failed drill is exactly when we want tickets).
    route_gaps = BashOperator(
        task_id="route_gaps", bash_command=make("route-gaps"), trigger_rule=TriggerRule.ALL_DONE
    )

    # Findings pipeline
    [qualys_findings, tenable_findings] >> correlate
    qualys_findings >> qualys_triage
    tenable_findings >> tenable_triage
    refresh_intel >> [qualys_triage, tenable_triage]
    [qualys_triage, tenable_triage] >> remediate

    # Continuity pipeline
    reachability >> gameday >> route_gaps
