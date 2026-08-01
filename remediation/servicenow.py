"""ServiceNow Table API client — create Change Requests (CM) for remediation projects.

Neutral integration (no Qualys/Tenable imports). Auth + instance come from the environment:
    SNOW_INSTANCE   e.g. dev12345  (or the full https://dev12345.service-now.com)
    SNOW_USER
    SNOW_PASSWORD   (basic auth; swap for OAuth in production)

Endpoints:
    POST /api/now/table/change_request      -> create a Change Request (vuln remediation)
    POST /api/now/table/incident            -> create an Incident (coverage / reachability gap)
    GET  /api/now/table/sys_user_group      -> resolve an assignment group name to sys_id
"""

from __future__ import annotations

import os
from dataclasses import dataclass

import requests

# ServiceNow change_request field conventions.
_PRIORITY_MAP = {"P1": "1", "P2": "2", "P3": "3"}          # 1=Critical .. 5=Planning
_RISK_MAP = {"emergency": "2", "normal": "3"}               # 2=High, 3=Moderate
_TYPE_MAP = {"emergency": "emergency", "normal": "normal"}  # ServiceNow change types
# incident urgency/impact by gap severity.
_INCIDENT_SEV = {"critical": ("1", "1"), "high": ("2", "2"), "medium": ("3", "3")}


@dataclass
class ServiceNowClient:
    instance: str
    user: str
    password: str
    timeout: int = 60

    @classmethod
    def from_env(cls) -> "ServiceNowClient":
        inst = os.environ["SNOW_INSTANCE"]
        return cls(instance=inst, user=os.environ["SNOW_USER"], password=os.environ["SNOW_PASSWORD"])

    @property
    def base_url(self) -> str:
        if self.instance.startswith("http"):
            return self.instance.rstrip("/")
        return f"https://{self.instance}.service-now.com"

    def _session(self) -> requests.Session:
        s = requests.Session()
        s.auth = (self.user, self.password)
        s.headers.update({"Accept": "application/json", "Content-Type": "application/json"})
        return s

    def resolve_group(self, name: str) -> str | None:
        """Return the sys_id for an assignment group name, or None if not found."""
        r = self._session().get(
            f"{self.base_url}/api/now/table/sys_user_group",
            params={"sysparm_query": f"name={name}", "sysparm_fields": "sys_id", "sysparm_limit": 1},
            timeout=self.timeout,
        )
        r.raise_for_status()
        rows = r.json().get("result", [])
        return rows[0]["sys_id"] if rows else None

    def create_change_request(
        self,
        *,
        short_description: str,
        description: str,
        assignment_group: str | None = None,
        priority: str = "P2",
        change_type: str = "normal",
        cmdb_ci: str | None = None,
        category: str = "Security",
    ) -> dict:
        """Create a Change Request; returns {'number','sys_id','url'}."""
        payload: dict[str, str] = {
            "short_description": short_description,
            "description": description,
            "type": _TYPE_MAP.get(change_type, "normal"),
            "priority": _PRIORITY_MAP.get(priority, "3"),
            "risk": _RISK_MAP.get(change_type, "3"),
            "category": category,
        }
        if assignment_group:
            # Accept a sys_id directly, else resolve by name.
            payload["assignment_group"] = (
                assignment_group if len(assignment_group) == 32 else (self.resolve_group(assignment_group) or "")
            )
        if cmdb_ci:
            payload["cmdb_ci"] = cmdb_ci

        return self._create("change_request", payload)

    def create_incident(
        self,
        *,
        short_description: str,
        description: str,
        assignment_group: str | None = None,
        severity: str = "high",
        category: str = "Security",
    ) -> dict:
        """Create an Incident — used for coverage / reachability gaps (operational issues)."""
        urgency, impact = _INCIDENT_SEV.get(severity, ("2", "2"))
        payload: dict[str, str] = {
            "short_description": short_description,
            "description": description,
            "urgency": urgency,
            "impact": impact,
            "category": category,
        }
        if assignment_group:
            payload["assignment_group"] = (
                assignment_group if len(assignment_group) == 32 else (self.resolve_group(assignment_group) or "")
            )
        return self._create("incident", payload)

    def _create(self, table: str, payload: dict) -> dict:
        r = self._session().post(
            f"{self.base_url}/api/now/table/{table}", json=payload, timeout=self.timeout
        )
        r.raise_for_status()
        result = r.json()["result"]
        return {
            "number": result.get("number", ""),
            "sys_id": result.get("sys_id", ""),
            "url": f"{self.base_url}/nav_to.do?uri={table}.do?sys_id={result.get('sys_id','')}",
        }
