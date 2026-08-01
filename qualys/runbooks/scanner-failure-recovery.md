# Runbook — Qualys Scanner Appliance Failure Recovery

**Trigger:** `qualys_vm.fleet.health_monitor` exits non-zero, or a scan fails with
`No scanner appliance available`.

## 1. Triage (automated)
- The health monitor already recorded which appliance(s) are unhealthy and why
  (`status`, signature drift). Pull the latest `qualys_fleet.json` artifact.
- Confirm scope: single appliance vs. regional (APAC/EMEA/NAMER) outage.

## 2. Immediate mitigation
- **Reassign in-flight/queued scans** to a healthy appliance in the same region:
  re-launch via `POST /api/2.0/fo/scan/` with `iscanner_name=<healthy-appliance>`.
- If the whole region is down, fail over to the nearest region's appliance that still
  has network reachability (check the reachability matrix before assuming it can scan).

## 3. Recover the appliance
| Symptom | Action |
|---|---|
| `status=offline`, VM up | Restart the scanner service; verify outbound 443 to the Qualys platform. |
| VM down / unrecoverable | Re-provision from Terraform (`iac/terraform/qualys-virtual-scanner`) + re-personalize. |
| Signature drift | Force a manifest/software update; confirm `ml_version == ml_latest`. |
| Auth/registration lost | Re-issue personalization code via API, re-register. |

## 4. Verify
- Re-run `python -m qualys_vm.fleet.health_monitor` → expect exit 0.
- Launch a canary scan against one known host; confirm results return.

## 5. Post-incident
- File the timeline; if root cause is systemic, add a check to the health monitor.
- Update the coverage-exercise game-day scenario if this was a novel failure mode.
