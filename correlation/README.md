# Correlation Layer

The neutral seam between the two scanner codebases. It **imports neither** — it consumes
the normalized JSONL both emit and produces coverage + deduplicated findings.

```
qualys/  ──emit──▶  qualys_findings.jsonl  ─┐
                                            ├─▶  normalize_and_correlate.py  ─▶ correlated.jsonl + coverage summary
tenable/ ──emit──▶ tenable_findings.jsonl ─┘
```

## The shared finding contract
Every line in a `*_findings.jsonl` file is one JSON object:

| field | meaning |
|---|---|
| `source` | `qualys` \| `tenable` |
| `asset_id` | platform asset id |
| `hostname` / `ip` | asset identity used for correlation |
| `cve` | CVE id (may be empty for non-CVE detections) |
| `detector_id` | Qualys QID or Tenable plugin id |
| `title` | short description |
| `severity` | normalized 0–4 (Info→Critical) |
| `first_seen` / `last_seen` | detection timestamps |

## Run
```bash
python normalize_and_correlate.py \
    ../qualys/qualys_findings.jsonl \
    ../tenable/tenable_findings.jsonl \
    --out correlated.jsonl
```

Output includes the **coverage gap** — assets only one scanner can see, which is the
signal for a reachability or agent-deployment follow-up.
