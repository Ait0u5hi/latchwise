# latchwise: `make ci` is what CI runs, and what to run before a change.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := ci

# Python 3.11 or newer: the newest one found on PATH unless PYTHON is set.
PYTHON ?= $(firstword $(foreach p,python3.13 python3.12 python3.11,$(shell command -v $(p) 2>/dev/null)) python3)
VENV := .venv
VPY := $(VENV)/bin/python

.PHONY: ci public vendored venv lint test conformance clean

ci: public vendored lint test conformance
	@echo "ci: every check passed"

# Text is written for an outside reader: no private names, machine paths or addresses, session ids or
# internal-voice phrases (scripts/check_public_text.py, pinned in scripts/vendored.sha256).
public:
	$(PYTHON) scripts/check_public_text.py .

# Copies from other repositories are unchanged.
vendored:
	grep -v '^#' scripts/vendored.sha256 | sha256sum -c --quiet

# The hash-pinned requirements, as wheels only. Rebuilt when they change.
venv: $(VENV)/.ready

$(VENV)/.ready: requirements-ci.txt
	@$(PYTHON) -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else "latchwise needs Python 3.11 or newer: run make with PYTHON=python3.11 (or newer)")'
	rm -rf $(VENV)
	$(PYTHON) -m venv $(VENV)
	$(VPY) -m pip install --quiet --disable-pip-version-check --require-hashes --only-binary=:all: -r requirements-ci.txt
	touch $@

lint: venv
	$(VENV)/bin/ruff check python conformance

# The Python files' tests, including the example server against the conformance check.
test: venv
	cd python/tests && ../../$(VPY) -m unittest discover -s . -t . -q

# The conformance check's own tests: a planted fault must fail the rule it breaks.
conformance: venv
	cd conformance && ../$(VPY) -m unittest -q test_sign_in_check

clean:
	rm -rf $(VENV) .ruff_cache
	find . -name __pycache__ -prune -exec rm -rf {} +
