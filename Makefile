# ptjanus6 - developer & verification runner
#
# Layer 1 (unit/safety tests)  : make test          - no root, sends nothing
# Layer 2 (live impact labs)   : make labs          - needs root + containerlab + docker
#
# Run `make help` for the full list.

PYTHON ?= python3
PIP    ?= $(PYTHON) -m pip
LAB_IMAGE ?= ptjanus6-lab:latest
LABS   := nd dhcpv6 dslite nat64 tunnels xlat464 mape

.DEFAULT_GOAL := help

# ---------------------------------------------------------------- dev / layer 1
.PHONY: install install-dev
install:        ## install the package (runtime deps only)
	$(PIP) install -e .
install-dev:    ## install with dev extras (pytest, ruff, mypy)
	$(PIP) install -e ".[dev]"

.PHONY: test test-cov lint typecheck check
test:           ## Layer 1: run the unit/safety suite (no root, zero packets)
	$(PYTHON) -m pytest -q
test-cov:       ## Layer 1 with coverage report
	$(PYTHON) -m pytest -q --cov=ptjanus6 --cov-report=term-missing
lint:           ## style check (ruff)
	$(PYTHON) -m ruff check ptjanus6 tests
typecheck:      ## static types (mypy)
	$(PYTHON) -m mypy ptjanus6
check: lint test  ## lint + unit tests (the pre-commit gate)

.PHONY: list
list:           ## print the attack coverage matrix
	$(PYTHON) -m ptjanus6 list

# ------------------------------------------------------------ layer 2: impact labs
# Each lab: build image -> deploy topology -> snapshot/attack/assert -> always destroy.
.PHONY: lab-image labs $(addprefix lab-,$(LABS))
lab-image:      ## build the shared lab Docker image (needs docker)
	sudo docker build -t $(LAB_IMAGE) labs/image

$(addprefix lab-,$(LABS)): lab-%: lab-image
	@echo ">>> impact lab: $*"
	cd labs/$* && sudo clab deploy -t $*.clab.yml \
	  && ( \
	    rc=0; \
	    sudo bash impact.sh || rc=1; \
	    if [ -f impact_provision.sh ]; then sudo bash impact_provision.sh || rc=1; fi; \
	    if [ -f impact_snmp.sh ]; then sudo bash impact_snmp.sh || rc=1; fi; \
	    sudo clab destroy -t $*.clab.yml --cleanup; \
	    exit $$rc; \
	  )

labs: $(addprefix lab-,$(LABS))  ## run every impact lab in turn (root + containerlab)

# ----------------------------------------------------------------------- housekeeping
.PHONY: clean
clean:          ## remove caches and build artifacts
	rm -rf build dist *.egg-info .pytest_cache .ruff_cache .mypy_cache
	find . -type d -name __pycache__ -prune -exec rm -rf {} +

.PHONY: help
help:           ## show this help
	@grep -hE '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
	  | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'
