# Runbook — Tenable Scanner Failure Recovery

**Trigger:** `tenable_vm.fleet.health_monitor` exits non-zero, or a scan reports no
available scanner.

## 1. Triage (automated)
- Pull the latest `tenable_fleet.json`; the monitor already recorded which scanners are
  off/expired and why.
- Determine scope: single scanner vs. regional (APAC/EMEA/NAMER) outage.

## 2. Immediate mitigation
- **Re-target the scan** to a healthy scanner in the same network via
  `POST /scans/{scan_id}/launch` (assign to a live scanner / scanner group).
- Region down → fail over to the nearest network with confirmed reachability.

## 3. Recover the scanner
| Symptom | Action |
|---|---|
| `status != on`, VM up | Restart `nessusd`; verify outbound 443 to cloud.tenable.com. |
| VM down / unrecoverable | Re-provision from Terraform (`iac/terraform/tenable-scanner`) + re-link. |
| Plugins stale | Force a plugin update; confirm feed is current. |
| Link lost | Re-link with `nessuscli agent link` / re-issue linking key from Vault. |
| License expired | Escalate to license owner; move load to licensed scanners meanwhile. |

## 4. Verify
- Re-run `python -m tenable_vm.fleet.health_monitor` → expect exit 0.
- Launch a canary scan against one known host; confirm results return.

## 5. Post-incident
- Record the timeline; systemic root cause → add a health-monitor check.
- Update the game-day scenario if this was a novel failure mode.
