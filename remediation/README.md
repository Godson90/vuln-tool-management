# Remediation Layer

Neutral layer that turns **triaged findings** into **remediation projects** and routes them
to an assignment group or a **ServiceNow Change Request (CM)**. Imports neither platform
codebase — it consumes the remediation-candidate JSONL that each `triage` module emits.

```
qualys/  triage ─▶ qualys_candidates.jsonl  ─┐
                                             ├─▶ build_projects.py ─▶ projects.json
tenable/ triage ─▶ tenable_candidates.jsonl ─┘                    └─▶ ServiceNow change_request (CM)
```

## Triage policy (in each platform codebase)
A finding becomes a remediation candidate only if **all** hold:

| Gate | Signal |
|---|---|
| **High or Critical** | Qualys severity 4/5 · Tenable `high`/`critical` |
| **Exploitable** | CISA KEV · EPSS ≥ 0.5 · Qualys QDS ≥ 70 · Tenable `exploit_available` / VPR ≥ 7 |
| **Exposed** | internet-facing **or** business-critical (from CMDB context; public-IP + ACR/ACS fallback) |

Priority tiers among candidates:

| Priority | Condition | ServiceNow change |
|---|---|---|
| **P1** | internet-facing **and** business-critical | Emergency (if Critical + exploitable) |
| **P2** | internet-facing | Emergency / Normal |
| **P3** | business-critical only | Normal |

The CMDB asset context (`--context cmdb.json`) is authoritative for internet-facing /
business-critical / owner-group. Format:
```json
{ "10.0.0.1": { "internet_facing": true, "business_critical": true, "owner_group": "web-platform" } }
```

## The candidate contract
See `models.py` for the full field list. Both triage modules emit exactly this shape, which
is the only coupling between the platforms and this layer — a data contract, not an import.

## Routing
```bash
# 1) triage each platform (offline replay shown; drop --input to hit the live API)
python -m qualys_vm.triage  --input raw_qualys.jsonl  --out qualys_candidates.jsonl  --kev kev.json
python -m tenable_vm.triage --input raw_tenable.jsonl --out tenable_candidates.jsonl --kev kev.json

# 2) build projects and route
python build_projects.py qualys_candidates.jsonl tenable_candidates.jsonl            # rollup only
python build_projects.py *_candidates.jsonl --assign-group                           # assign to owner groups
python build_projects.py *_candidates.jsonl --servicenow                             # DRY RUN: print CM payloads
python build_projects.py *_candidates.jsonl --servicenow --create                    # open the CMs
```

ServiceNow creation is **dry-run by default** — `--create` is required to open real changes.
Set `SNOW_INSTANCE`, `SNOW_USER`, `SNOW_PASSWORD` first.
