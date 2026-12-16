# euRedact — one entry point for every check.
#
# Two tiers, split by what they need:
#
#   make check    what CI runs. No corpus, no network. Run before every commit.
#   make verify   everything, including the corpus checks CI cannot run.
#                 Run before every release, and after any change to ranking,
#                 suppression or validation.
#
# The corpus lives outside the repository, so `make check` cannot cover the
# properties that matter most at scale. That gap is exactly where the
# IP-address truncation leak lived: twenty documents in CI said nothing, and
# 4,611 documents found it in one pass. Set EUREDACT_CORPUS if yours is
# somewhere other than ../Data-Generation.

PY      ?= python3
# Sampled by default so the gate stays runnable; the sample is spread evenly
# across both corpora, not a prefix. `make sweep-full` walks all ~187,000.
SWEEP_LIMIT   ?= 20000
PARITY_LIMIT  ?= 2000
PYDIR    = euredact-python
TSDIR    = euredact-ts
PYTHONPATH_ := $(CURDIR)/$(PYDIR)/src

.DEFAULT_GOAL := help
.PHONY: help check verify test-py test-ts lint conformance sweep sweep-full parity eval regression-corpus bench clean n8n n8n-e2e litellm

help:
	@echo "euRedact checks"
	@echo
	@echo "  make check     lint + both test suites + conformance   (CI-equivalent, fast)"
	@echo "  make verify    check + sweep + parity + eval           (pre-release, needs corpus)"
	@echo
	@echo "  make lint          ruff over the Python sources"
	@echo "  make test-py       Python suite"
	@echo "  make test-ts       TypeScript typecheck, build and suite"
	@echo "  make conformance   shared vectors, both runtimes"
	@echo "  make sweep         corpus-scale property sweep ($(SWEEP_LIMIT) sampled)"
	@echo "  make sweep-full    the same, over every document (~187,000)"
	@echo "  make parity        do both SDKs mask the same characters?"
	@echo "  make eval          accuracy over the full corpus"
	@echo "  make regression-corpus  write the regression records into EUREDACT_CORPUS"
	@echo "  make bench         latency, both runtimes"
	@echo "  make n8n           the n8n node: typecheck, build, tests, n8n's scanner (needs npm)"
	@echo "  make n8n-e2e       the n8n node in a real n8n, against a local fake gateway (needs Docker)"
	@echo "  make litellm       the LiteLLM guardrail: lint, tests, the real proxy with a mock model (needs uv)"
	@echo
	@echo "  EUREDACT_CORPUS=<dir>  where the generated datasets live"

# ── CI-equivalent ───────────────────────────────────────────────────────

check: lint test-py test-ts
	@echo
	@echo "check passed — this is what CI runs."
	@echo "Before a release run 'make verify': the corpus checks are not in CI."

# The n8n node bundles the TypeScript core, so a core change can break it.
# Not part of check: it installs n8n-workflow and runs n8n's scanner from npm.
n8n:
	@echo "==> n8n node (integrations/n8n)"
	@cd integrations/n8n && npm ci --silent && npm run typecheck && npm test && npm run scan

n8n-e2e:
	@echo "==> n8n node in n8n (Docker)"
	@cd integrations/n8n && npm ci --silent && python3 e2e/run.py

# The LiteLLM guardrail, on the Python SDK from this checkout, including the
# real LiteLLM proxy with a mock model. Not part of check: it installs litellm
# and its proxy (about 750 MB) into a venv of its own.
LITELLM_VENV ?= $(HOME)/.cache/euredact/venvs/litellm-dev
litellm:
	@echo "==> LiteLLM guardrail (integrations/litellm)"
	@test -x $(LITELLM_VENV)/bin/python || uv venv -q --python 3.12 $(LITELLM_VENV)
	@VIRTUAL_ENV=$(LITELLM_VENV) uv pip install -q -r integrations/litellm/requirements-dev.txt -e $(PYDIR)
	@VIRTUAL_ENV=$(LITELLM_VENV) uv pip install -q --no-deps -e integrations/litellm
	@cd integrations/litellm && ruff check src tests && $(LITELLM_VENV)/bin/python -m pytest -q -p no:warnings

lint:
	@echo "==> ruff"
	@cd $(PYDIR) && ruff check src/

test-py:
	@echo "==> python suite"
	@cd $(PYDIR) && PYTHONPATH=src $(PY) -m pytest tests/ -q

test-ts:
	@echo "==> typescript typecheck, build and suite"
	@cd $(TSDIR) && npx tsc --noEmit && npm run --silent build >/dev/null && npm test --silent

conformance:
	@echo "==> shared conformance vectors"
	@cd $(PYDIR) && PYTHONPATH=src $(PY) -m pytest tests/test_conformance.py -q
	@cd $(TSDIR) && npm run --silent test:conformance

# ── Corpus-scale, not runnable in CI ────────────────────────────────────

verify: check sweep parity eval
	@echo
	@echo "verify passed — safe to release."

sweep:
	@echo "==> corpus property sweep ($(SWEEP_LIMIT) documents, evenly sampled)"
	@cd $(PYDIR) && PYTHONPATH=src $(PY) tests/sweep.py --limit $(SWEEP_LIMIT)

sweep-full:
	@echo "==> corpus property sweep (every document)"
	@cd $(PYDIR) && PYTHONPATH=src $(PY) tests/sweep.py

parity:
	@echo "==> cross-SDK masking parity ($(PARITY_LIMIT) documents)"
	@$(PY) scripts/parity.py --limit $(PARITY_LIMIT)

# RESULTS=docs/corpus-results also writes the per-type results the
# Instructions for use publish (JSON + markdown, rules-engine#109).
RESULTS ?=
eval:
	@echo "==> accuracy over the full corpus"
	@cd $(PYDIR) && PYTHONPATH=src $(PY) tests/eval_full.py $(if $(RESULTS),--results $(abspath $(RESULTS)))

# The layouts the generated corpus lacked, as corpus records, so eval, sweep and
# parity see them. Deterministic: rerunning rewrites the same file. The same
# records gate `make check` through tests/test_regression_corpus.py.
regression-corpus:
	@test -n "$(EUREDACT_CORPUS)" || { echo "set EUREDACT_CORPUS"; exit 1; }
	@cd $(PYDIR) && PYTHONPATH=src $(PY) tests/regression_corpus.py --write "$(EUREDACT_CORPUS)"

bench:
	@echo "==> latency"
	@cd $(PYDIR) && PYTHONPATH=src $(PY) tests/benchmark.py
	@cd $(TSDIR) && npm run --silent benchmark

clean:
	@rm -rf $(TSDIR)/dist $(PYDIR)/.pytest_cache $(PYDIR)/.ruff_cache
	@find $(PYDIR) -name __pycache__ -type d -prune -exec rm -rf {} +
