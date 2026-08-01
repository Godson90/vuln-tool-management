"""Threat-intel enrichment for triage: CISA KEV + FIRST EPSS, keyed by CVE.

Self-contained (no shared import) so the Qualys codebase stays independent. Works offline
from local cache files; can refresh online when allowed.

  * CISA KEV  -> is the CVE known-exploited in the wild? (the strongest exploit signal)
  * EPSS      -> probability [0..1] the CVE will be exploited in the next 30 days.
"""

from __future__ import annotations

import json
from pathlib import Path

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"


class ThreatIntel:
    def __init__(self, kev: set[str] | None = None, epss: dict[str, float] | None = None):
        self.kev = kev or set()
        self.epss = epss or {}

    @classmethod
    def from_cache(cls, kev_path: str | None = None, epss_path: str | None = None) -> "ThreatIntel":
        kev: set[str] = set()
        epss: dict[str, float] = {}
        if kev_path and Path(kev_path).exists():
            data = json.loads(Path(kev_path).read_text())
            kev = {v["cveID"] for v in data.get("vulnerabilities", [])}
        if epss_path and Path(epss_path).exists():
            epss = json.loads(Path(epss_path).read_text())
        return cls(kev, epss)

    def refresh_online(self, cves: list[str]) -> None:
        """Best-effort refresh; silently keeps existing data if the network is unavailable."""
        try:
            import requests

            self.kev = {
                v["cveID"]
                for v in requests.get(KEV_URL, timeout=30).json().get("vulnerabilities", [])
            }
            for i in range(0, len(cves), 100):  # EPSS API accepts batches
                batch = ",".join(c for c in cves[i : i + 100] if c)
                if not batch:
                    continue
                resp = requests.get(EPSS_URL, params={"cve": batch}, timeout=30).json()
                for row in resp.get("data", []):
                    self.epss[row["cve"]] = float(row["epss"])
        except Exception:  # pragma: no cover - enrichment is best-effort
            pass

    def is_kev(self, cve: str) -> bool:
        return bool(cve) and cve in self.kev

    def epss_score(self, cve: str) -> float | None:
        return self.epss.get(cve)
