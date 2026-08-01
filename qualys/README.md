# Qualys VM Automation

Self-contained automation codebase for the **Qualys** side of the global scanner program.
Independent of the `tenable/` codebase — the two only meet at the shared JSONL finding
contract consumed by `../correlation/`.

## Layout
```
qualys/
├── src/qualys_vm/
│   ├── client.py                  # Qualys API 2.0 client (appliances, scans, findings)
│   ├── config.py                  # YAML structure + env-var secrets
│   ├── fleet/health_monitor.py    # appliance health -> alert (non-zero exit)
│   ├── findings/export_findings.py# host detections -> normalized JSONL
│   └── ai/governance.py           # redact / validate / audit gates for AI use
├── config/                        # config.example.yaml + option-profile-as-code
├── packaging/                     # Cloud Agent packaging (Linux .sh, Windows .ps1)
├── iac/                           # Terraform (virtual scanner) + Ansible (agent deploy)
├── runbooks/                      # failure recovery, continuity
└── .github/workflows/ci.yml       # lint, test, profile + terraform validation
```

## Quick start
```bash
cd qualys
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env            # fill from your secrets manager
cp config/config.example.yaml config/config.yaml
set -a; source .env; set +a
export PYTHONPATH=src

python -m qualys_vm.fleet.health_monitor --format table
python -m qualys_vm.findings.export_findings --out qualys_findings.jsonl
```

## Auth notes
- Basic auth over TLS; every request carries `X-Requested-With`.
- `QUALYS_BASE_URL` is platform-specific (Help > About in the console).
- Use a dedicated service account with least-privilege API roles.
