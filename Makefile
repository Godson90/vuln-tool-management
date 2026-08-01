# Scanner Fleet Automation — pipeline orchestration.
# The Airflow DAG (airflow/dags/vuln_scan_pipeline.py) calls these same targets, so the
# command logic lives in exactly one place: here.
#
# Live steps (findings/triage/scheduler/reachability) need real creds in the environment
# and a config/config.yaml per codebase — see docs/PRODUCTION-RUNBOOK.md. `test`, `lint`,
# `clean`, and `help` run with no creds.

ROOT  := $(shell pwd)
OUT   ?= $(ROOT)/artifacts
VENV  := $(ROOT)/.venv
PY    := $(if $(wildcard $(VENV)/bin/python),$(VENV)/bin/python,python3)
CHROME ?= /Applications/Google Chrome.app/Contents/MacOS/Google Chrome

# --- tunables (override on the command line, e.g. `make pipeline CREATE=--create`) --------
TRANSPORT    ?= local                                   # local | agent | ssh
REACH_CONFIG ?= $(ROOT)/reachability/reachability.example.yaml
GROUP        ?= NetworkSecurity                         # ServiceNow assignment group
CREATE       ?=                                         # set to --create to open real tickets
CONTEXT      ?= $(ROOT)/cmdb.json                       # CMDB asset context for triage
KEV          ?= $(ROOT)/kev.json                        # CISA KEV cache
EPSS         ?= $(ROOT)/epss.json                        # EPSS cache
REFRESH      ?=                                          # set to 1 to fetch KEV/EPSS online

# Include optional flags only when the backing file exists.
CTX_FLAG  = $(if $(wildcard $(CONTEXT)),--context $(CONTEXT),)
KEV_FLAG  = $(if $(wildcard $(KEV)),--kev $(KEV),)
EPSS_FLAG = $(if $(wildcard $(EPSS)),--epss $(EPSS),)
REFRESH_FLAG = $(if $(REFRESH),--refresh-intel,)
INTEL_FLAGS = $(CTX_FLAG) $(KEV_FLAG) $(EPSS_FLAG) $(REFRESH_FLAG)

QRUN = cd $(ROOT)/qualys  && PYTHONPATH=src $(PY) -m
TRUN = cd $(ROOT)/tenable && PYTHONPATH=src $(PY) -m

.PHONY: help install test lint clean \
        health qualys-health tenable-health \
        findings qualys-findings tenable-findings correlate \
        triage qualys-triage tenable-triage refresh-intel \
        remediate reachability gameday route-gaps pipeline runbook-pdf

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
	  awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-18s\033[0m %s\n",$$1,$$2}'

install: ## Create .venv and install all dependencies
	python3 -m venv $(VENV)
	$(VENV)/bin/pip install -q -U pip
	$(VENV)/bin/pip install -q -r qualys/requirements.txt -r tenable/requirements.txt markdown
	@echo "installed into $(VENV)"

test: ## Run all six unit-test suites
	@for d in qualys tenable remediation reachability correlation gameday; do \
	  echo "== $$d =="; (cd $$d && $(PY) -m pytest -q) || exit 1; \
	done

lint: ## Lint python (ruff if available)
	@command -v ruff >/dev/null 2>&1 && \
	  ruff check qualys/src tenable/src correlation remediation reachability gameday || \
	  echo "ruff not installed; skipping"

# --- fleet health (informational; non-zero exit = unhealthy, for alerting) ----------------
qualys-health: ## Qualys fleet health -> artifacts/qualys_fleet.json
	@mkdir -p $(OUT)
	$(QRUN) qualys_vm.fleet.health_monitor --format json > $(OUT)/qualys_fleet.json

tenable-health: ## Tenable fleet health -> artifacts/tenable_fleet.json
	@mkdir -p $(OUT)
	$(TRUN) tenable_vm.fleet.health_monitor --format json > $(OUT)/tenable_fleet.json

health: qualys-health tenable-health ## Fleet health for both platforms

# --- findings -----------------------------------------------------------------------------
qualys-findings: ## Export + normalize Qualys findings
	@mkdir -p $(OUT)
	$(QRUN) qualys_vm.findings.export_findings --out $(OUT)/qualys_findings.jsonl

tenable-findings: ## Export + normalize Tenable findings
	@mkdir -p $(OUT)
	$(TRUN) tenable_vm.findings.export_findings --out $(OUT)/tenable_findings.jsonl

findings: qualys-findings tenable-findings ## Findings for both platforms

correlate: ## Cross-platform coverage + dedup
	@mkdir -p $(OUT)
	cd $(ROOT)/correlation && $(PY) normalize_and_correlate.py \
	  $(OUT)/qualys_findings.jsonl $(OUT)/tenable_findings.jsonl --out $(OUT)/correlated.jsonl

# --- triage -------------------------------------------------------------------------------
refresh-intel: ## Download the CISA KEV cache to $(KEV)
	@mkdir -p $(dir $(KEV))
	curl -sf https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json \
	  -o $(KEV) && echo "wrote $(KEV)"

qualys-triage: ## Triage Qualys findings -> candidates
	@mkdir -p $(OUT)
	$(QRUN) qualys_vm.triage --out $(OUT)/qualys_candidates.jsonl $(INTEL_FLAGS)

tenable-triage: ## Triage Tenable findings -> candidates
	@mkdir -p $(OUT)
	$(TRUN) tenable_vm.triage --out $(OUT)/tenable_candidates.jsonl $(INTEL_FLAGS)

triage: qualys-triage tenable-triage ## Triage for both platforms

remediate: ## Build remediation projects -> ServiceNow CM (dry-run unless CREATE=--create)
	@mkdir -p $(OUT)
	cd $(ROOT)/remediation && $(PY) build_projects.py \
	  $(OUT)/qualys_candidates.jsonl $(OUT)/tenable_candidates.jsonl \
	  --out $(OUT)/projects.json --servicenow $(CREATE)

# --- reachability + continuity ------------------------------------------------------------
reachability: ## Reachability matrix -> gaps + live game-day world (fail-soft)
	@mkdir -p $(OUT)
	-cd $(ROOT)/reachability && $(PY) check_reachability.py --config $(REACH_CONFIG) \
	  --transport $(TRANSPORT) --emit-gaps $(OUT)/reach_gaps.jsonl --emit-world $(OUT)/world.yaml

gameday: ## Coverage exercise on the generated world (fail-soft)
	@mkdir -p $(OUT)
	-cd $(ROOT)/gameday && $(PY) run_gameday.py --world $(OUT)/world.yaml \
	  --emit-gaps $(OUT)/coverage_gaps.jsonl

route-gaps: ## Route reachability + game-day gaps -> ServiceNow incidents (dry-run unless CREATE)
	cd $(ROOT)/remediation && $(PY) route_reachability.py \
	  $(OUT)/reach_gaps.jsonl $(OUT)/coverage_gaps.jsonl --group $(GROUP) $(CREATE)

# --- the whole chain ----------------------------------------------------------------------
pipeline: ## Run the full daily chain (dry-run tickets unless CREATE=--create)
	@$(MAKE) findings
	@$(MAKE) correlate
	@$(MAKE) triage
	@$(MAKE) remediate
	@$(MAKE) reachability
	@$(MAKE) gameday
	@$(MAKE) route-gaps
	@echo "pipeline complete -> $(OUT)"

runbook-pdf: ## Regenerate docs/PRODUCTION-RUNBOOK.pdf (needs Chrome + markdown)
	@mkdir -p $(OUT)
	$(PY) scripts/md2html.py docs/PRODUCTION-RUNBOOK.md $(OUT)/runbook.html
	@rm -f docs/PRODUCTION-RUNBOOK.pdf
	@# Chrome headless writes the PDF then lingers; background it, wait for the file, then kill.
	@"$(CHROME)" --headless=new --disable-gpu --no-pdf-header-footer \
	  --user-data-dir=$(OUT)/chrome-profile \
	  --print-to-pdf=docs/PRODUCTION-RUNBOOK.pdf "file://$(OUT)/runbook.html" >/dev/null 2>&1 & \
	  CPID=$$!; \
	  for i in $$(seq 1 30); do [ -s docs/PRODUCTION-RUNBOOK.pdf ] && break; sleep 1; done; \
	  sleep 1; kill $$CPID 2>/dev/null; pkill -f "Chrome.*headless" 2>/dev/null; true
	@echo "wrote docs/PRODUCTION-RUNBOOK.pdf ($$(wc -c < docs/PRODUCTION-RUNBOOK.pdf) bytes)"

clean: ## Remove build artifacts and caches
	rm -rf $(OUT)
	find . -type d \( -name __pycache__ -o -name .pytest_cache \) -exec rm -rf {} + 2>/dev/null || true
	@echo "cleaned"
