"""Qualys VM/PC API 2.0 client (standalone).

Thin, dependency-light wrapper over the Qualys "fo" API (form-encoded requests, XML
responses) plus the QPS REST endpoints used for tagging / cloud agents.

Auth model (per Qualys API docs):
  * HTTP Basic auth over TLS.
  * Every request MUST carry an ``X-Requested-With`` header or Qualys rejects it.
  * The base URL is platform-specific (e.g. ``https://qualysapi.qg1.apps.qualys.com``,
    ``https://qualysapi.qg2.apps.qualys.com``, ``https://qualysapi.qualys.eu`` ...).
    Find yours in the Qualys UI under Help > About.

Endpoints referenced (Qualys API Quick Reference / VM & PA User Guide):
  * List scanner appliances .... POST /api/2.0/fo/appliance/                (action=list)
  * Launch / list scans ........ POST /api/2.0/fo/scan/                     (action=launch|list)
  * Option profiles (VM) ....... POST /api/2.0/fo/subscription/option_profile/vm/
  * Host detection (findings) .. POST /api/2.0/fo/asset/host/vm/detection/  (action=list)
  * Cloud Agent activation keys  POST /qps/rest/1.0/search/ca/agentasset
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Iterator
from xml.etree import ElementTree as ET

import requests


@dataclass
class QualysClient:
    base_url: str
    username: str
    password: str
    timeout: int = 300
    max_retries: int = 3
    _session: requests.Session = field(default_factory=requests.Session, repr=False)

    def __post_init__(self) -> None:
        self.base_url = self.base_url.rstrip("/")
        self._session.auth = (self.username, self.password)
        # The header Qualys requires on every single call.
        self._session.headers.update({"X-Requested-With": "vuln-scan-automation"})

    # ---- low-level -------------------------------------------------------
    def _fo(self, path: str, params: dict[str, Any]) -> ET.Element:
        """Call an /api/2.0/fo/* endpoint and return the parsed XML root."""
        url = f"{self.base_url}{path}"
        for attempt in range(1, self.max_retries + 1):
            resp = self._session.post(url, data=params, timeout=self.timeout)
            # 409 = concurrency / rate limit; back off and retry.
            if resp.status_code == 409 and attempt < self.max_retries:
                time.sleep(min(2 ** attempt, 30))
                continue
            resp.raise_for_status()
            return ET.fromstring(resp.content)
        raise RuntimeError(f"Qualys request to {path} exhausted retries")

    # ---- fleet -----------------------------------------------------------
    def list_appliances(self) -> list[dict[str, str]]:
        """Every scanner appliance (physical/virtual/offline) with health fields.

        Maps to ``/api/2.0/fo/appliance/?action=list&output_mode=full``.
        """
        root = self._fo("/api/2.0/fo/appliance/", {"action": "list", "output_mode": "full"})
        return [
            {c.tag.lower(): (c.text or "") for c in node}
            for node in root.iter("APPLIANCE")
        ]

    # ---- scans -----------------------------------------------------------
    def list_scans(self, state: str | None = None) -> list[dict[str, str]]:
        params: dict[str, Any] = {"action": "list"}
        if state:
            params["state"] = state  # Running | Finished | Canceled | Error
        root = self._fo("/api/2.0/fo/scan/", params)
        return [{c.tag.lower(): (c.text or "") for c in n} for n in root.iter("SCAN")]

    def launch_scan(
        self,
        title: str,
        option_profile_id: int,
        *,
        ip: str | None = None,
        asset_groups: str | None = None,
        scanner_appliance: str | None = None,
    ) -> str:
        """Launch a VM scan; returns the scan reference (e.g. ``scan/123.456``)."""
        params: dict[str, Any] = {
            "action": "launch",
            "scan_title": title,
            "option_id": option_profile_id,
        }
        if ip:
            params["ip"] = ip
        if asset_groups:
            params["asset_groups"] = asset_groups
        if scanner_appliance:
            params["iscanner_name"] = scanner_appliance
        root = self._fo("/api/2.0/fo/scan/", params)
        for item in root.iter("ITEM"):
            if item.findtext("KEY") == "REFERENCE":
                return item.findtext("VALUE") or ""
        return ""

    # ---- option profiles (profile-as-code) -------------------------------
    def export_option_profiles(self) -> list[dict[str, str]]:
        """Export all VM option profiles, flattened to {tag.path: value}.

        ``/api/2.0/fo/subscription/option_profile/vm/?action=export`` — used by the
        drift check to compare the live console against the profile-as-code in git.
        """
        root = self._fo(
            "/api/2.0/fo/subscription/option_profile/vm/", {"action": "export"}
        )
        profiles: list[dict[str, str]] = []
        for op in root.iter("OPTION_PROFILE"):
            flat: dict[str, str] = {}

            def _walk(node, prefix=""):
                children = list(node)
                if not children and node.text and node.text.strip():
                    flat[prefix.rstrip(".").lower()] = node.text.strip()
                for c in children:
                    _walk(c, f"{prefix}{c.tag}.")

            _walk(op)
            profiles.append(flat)
        return profiles

    # ---- findings --------------------------------------------------------
    def host_detections(
        self, *, ids: str | None = None, severities: str | None = None, extra: dict | None = None
    ) -> Iterator[dict[str, Any]]:
        """Yield host+detection records from the Host List Detection API.

        ``/api/2.0/fo/asset/host/vm/detection/?action=list`` — the canonical pull for
        current vuln state. Follows Qualys's URL-based truncation pagination.
        """
        params: dict[str, Any] = {"action": "list", "truncation_limit": 1000}
        if ids:
            params["ids"] = ids
        if severities:
            params["severities"] = severities  # e.g. "3,4,5"
        if extra:
            params.update(extra)

        path = "/api/2.0/fo/asset/host/vm/detection/"
        while True:
            root = self._fo(path, params)
            for host in root.iter("HOST"):
                base = {c.tag.lower(): (c.text or "") for c in host if c.tag != "DETECTION_LIST"}
                for det in host.iter("DETECTION"):
                    record = dict(base)
                    record.update({c.tag.lower(): (c.text or "") for c in det})
                    yield record
            next_url = root.findtext(".//WARNING/URL")
            if not next_url:
                break
            path = next_url[len(self.base_url):]
            params = {}  # cursor already encoded in the URL
