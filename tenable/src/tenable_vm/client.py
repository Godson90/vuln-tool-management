"""Tenable Vulnerability Management (Tenable.io) API client (standalone).

Wraps https://cloud.tenable.com. For heavy production use, prefer the official
``pyTenable`` SDK; this thin client keeps the scaffolding's reference calls readable.

Auth model (per developer.tenable.com):
  * Header ``X-ApiKeys: accessKey=<AK>; secretKey=<SK>`` on every request.
  * Keys generated per-user under My Account > API Keys (use a service account).

Endpoints referenced:
  * List scanners ......... GET  /scanners
  * List agents ........... GET  /scanners/{scanner_id}/agents
  * List / launch scans ... GET  /scans ; POST /scans/{scan_id}/launch
  * Vuln export ........... POST /vulns/export -> GET .../status -> GET .../chunks/{id}
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Iterator

import requests

DEFAULT_BASE = "https://cloud.tenable.com"


@dataclass
class TenableClient:
    access_key: str
    secret_key: str
    base_url: str = DEFAULT_BASE
    timeout: int = 120
    _session: requests.Session = field(default_factory=requests.Session, repr=False)

    def __post_init__(self) -> None:
        self.base_url = self.base_url.rstrip("/")
        self._session.headers.update(
            {
                "X-ApiKeys": f"accessKey={self.access_key}; secretKey={self.secret_key}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            }
        )

    def _get(self, path: str, **kw) -> Any:
        r = self._session.get(f"{self.base_url}{path}", timeout=self.timeout, **kw)
        r.raise_for_status()
        return r.json()

    def _post(self, path: str, json: dict | None = None) -> Any:
        r = self._session.post(f"{self.base_url}{path}", json=json or {}, timeout=self.timeout)
        r.raise_for_status()
        return r.json() if r.content else {}

    # ---- fleet -----------------------------------------------------------
    def list_scanners(self) -> list[dict[str, Any]]:
        return self._get("/scanners").get("scanners", [])

    def list_agents(self, scanner_id: int, *, limit: int = 5000) -> list[dict[str, Any]]:
        agents: list[dict[str, Any]] = []
        offset = 0
        while True:
            page = self._get(
                f"/scanners/{scanner_id}/agents", params={"limit": limit, "offset": offset}
            )
            batch = page.get("agents", [])
            agents.extend(batch)
            total = page.get("pagination", {}).get("total", len(agents))
            offset += limit
            if offset >= total or not batch:
                break
        return agents

    # ---- scans -----------------------------------------------------------
    def list_scans(self) -> list[dict[str, Any]]:
        return self._get("/scans").get("scans", [])

    def launch_scan(self, scan_id: int, *, alt_targets: list[str] | None = None) -> str:
        body = {"alt_targets": alt_targets} if alt_targets else {}
        return self._post(f"/scans/{scan_id}/launch", body).get("scan_uuid", "")

    def create_scan(
        self, *, name: str, policy_uuid: str, targets: str, scanner_id: int | None = None
    ) -> int:
        """Create a scan from a policy template; returns the new scan id.

        POST /scans — used by the orchestrator to materialize region-specific scans from
        the policy-as-code definitions.
        """
        settings: dict = {"name": name, "text_targets": targets, "enabled": True}
        if scanner_id:
            settings["scanner_id"] = scanner_id
        payload = {"uuid": policy_uuid, "settings": settings}
        return self._post("/scans", payload).get("scan", {}).get("id", 0)

    # ---- policies (policy-as-code) ---------------------------------------
    def list_policies(self) -> list[dict[str, Any]]:
        return self._get("/policies").get("policies", [])

    def get_policy(self, policy_id: int) -> dict[str, Any]:
        """GET /policies/{id} — full settings, used by the drift check."""
        return self._get(f"/policies/{policy_id}")

    # ---- findings --------------------------------------------------------
    def export_vulns(
        self,
        *,
        severities: list[str] | None = None,
        state: list[str] | None = None,
        num_assets: int = 500,
        poll_interval: int = 10,
    ) -> Iterator[dict[str, Any]]:
        """Run the async vuln export and yield every finding record.

        POST /vulns/export -> poll status -> stream each ready chunk.
        """
        filters: dict[str, Any] = {}
        if severities:
            filters["severity"] = severities
        if state:
            filters["state"] = state
        started = self._post("/vulns/export", {"num_assets": num_assets, "filters": filters})
        export_uuid = started["export_uuid"]

        fetched: set[int] = set()
        while True:
            status = self._get(f"/vulns/export/{export_uuid}/status")
            for chunk_id in status.get("chunks_available", []):
                if chunk_id in fetched:
                    continue
                for record in self._get(f"/vulns/export/{export_uuid}/chunks/{chunk_id}"):
                    yield record
                fetched.add(chunk_id)
            if status.get("status") in {"FINISHED", "ERROR", "CANCELLED"}:
                for chunk_id in status.get("chunks_available", []):
                    if chunk_id not in fetched:
                        for record in self._get(f"/vulns/export/{export_uuid}/chunks/{chunk_id}"):
                            yield record
                        fetched.add(chunk_id)
                break
            time.sleep(poll_interval)
