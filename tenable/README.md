# Tenable VM Automation

Self-contained automation codebase for the **Tenable** side of the global scanner program.
Independent of the `qualys/` codebase — the two only meet at the shared JSONL finding
contract consumed by `../correlation/`.

## Layout
```
tenable/
├── src/tenable_vm/
│   ├── client.py                  # Tenable.io API client (scanners, agents, scans, exports)
│   ├── config.py                  # YAML structure + env-var secrets
│   ├── fleet/health_monitor.py    # scanner health -> alert (non-zero exit)
│   ├── findings/export_findings.py# vuln export -> normalized JSONL
│   └── ai/governance.py           # redact / validate / audit gates for AI use
├── config/                        # config.example.yaml + scan-policy-as-code
├── packaging/                     # Nessus Agent packaging (Linux .sh, Windows .ps1)
├── iac/                           # Terraform (scanner) + Ansible (agent link/deploy)
├── runbooks/                      # failure recovery, continuity
└── .github/workflows/ci.yml       # lint, test, policy + terraform validation
```

## Quick start
```bash
cd tenable
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env            # fill from your secrets manager
cp config/config.example.yaml config/config.yaml
set -a; source .env; set +a
export PYTHONPATH=src

python -m tenable_vm.fleet.health_monitor --format table
python -m tenable_vm.findings.export_findings --out tenable_findings.jsonl
```

## Auth notes
- Header auth: `X-ApiKeys: accessKey=…; secretKey=…` on every request.
- Use a dedicated service account; scope keys to least privilege.
- For production, prefer the official `pyTenable` SDK.
