PYTHON ?= python3
VENV ?= .venv
BIN := $(VENV)/bin
SUT ?= ../fintech-payments-sandbox
IMAGE ?= api-security-testing

.PHONY: install lint typecheck test fast fuzz report summary serve-vuln docker-build docker-test clean

install: ## create the venv, install the suite and the system under test (from $(SUT) or GitHub)
	$(PYTHON) -m venv $(VENV)
	$(BIN)/pip install -q --upgrade pip
	$(BIN)/pip install -q -e ".[dev]"
	@if [ -d "$(SUT)" ]; then $(BIN)/pip install -q -e "$(SUT)"; \
	else $(BIN)/pip install -q "git+https://github.com/GeekingDEVIL/fintech-payments-sandbox@main"; fi

lint:
	$(BIN)/ruff check .
	$(BIN)/ruff format --check .
	$(BIN)/bandit -q -r secapi tools --severity-level medium

typecheck:
	$(BIN)/mypy

test: ## every check against both targets, fuzzing included
	$(BIN)/pytest -p no:randomly

fast: ## functional checks only (no Schemathesis)
	$(BIN)/pytest -p no:randomly -m "not fuzz"

fuzz:
	$(BIN)/pytest -p no:randomly -m fuzz

report: ## out/site/index.html from the recorded findings
	$(BIN)/python -m tools.report out/site

summary:
	$(BIN)/python -m tools.ci_summary

serve-vuln: ## run the vulnerable twin on 127.0.0.1:8081 for manual poking (never expose it)
	$(BIN)/python -m vulnapi 8081

docker-build:
	docker build -t $(IMAGE) .

docker-test: docker-build
	docker run --rm -v "$$PWD/out:/suite/out" $(IMAGE)

clean:
	rm -rf out .hypothesis .pytest_cache .mypy_cache .ruff_cache
