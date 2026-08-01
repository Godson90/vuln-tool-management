# Game-day / Coverage Exercise

Continuity testing for the scanner fleet: simulate scanner outages and prove scan coverage
survives. Fails (exit 1) if any single-scanner outage would leave a target with no coverage.

```
coverage model ─▶ run_gameday.py ─▶ report + PASS/FAIL
                                  └▶ coverage_gaps.jsonl ─▶ remediation/route_reachability.py ─▶ ServiceNow incident
```

## What it checks
| Check | Meaning |
|---|---|
| already uncovered | a target no vantage reaches right now — a live blind spot |
| single point of failure | a target reachable from exactly one scanner |
| single-outage simulation | for each scanner, which targets lose all coverage if it goes down |

## Run
```bash
cd gameday
python run_gameday.py --world world.example.yaml                       # report + exit code
python run_gameday.py --world world.example.yaml --emit-gaps gaps.jsonl # feed ServiceNow routing
```

## Coverage model
`world.yaml` lists the fleet and, per target, which vantages currently reach it. Two ways to
produce it:

```bash
# Generated (recommended) — from a live reachability run, so the drill reflects reality:
python ../reachability/check_reachability.py --config ../reachability/reachability.yaml \
    --transport agent --emit-world world.yaml

# Or hand-maintained for a pure tabletop drill (see world.example.yaml).
```
Because it's a model, the drill itself never touches production.

## Closing the loop
`--emit-gaps` writes the same operational-gap JSONL the reachability layer emits, so a proven
blind spot flows straight into `remediation/route_reachability.py` and opens a ServiceNow
**incident** for the network/security team.

## Cadence
Run on a schedule (monthly) and after any change to the fleet or segmentation. Wire the exit
code into CI so a change that introduces a single-scanner coverage dependency fails review.
