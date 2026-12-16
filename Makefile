.PHONY: install run test lint format typecheck check scan docker

install:
	python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"

run:
	.venv/bin/uvicorn guardrail_auditor.main:create_app --factory --reload

test:
	.venv/bin/pytest --cov

lint:
	.venv/bin/ruff check . && .venv/bin/ruff format --check .

format:
	.venv/bin/ruff format . && .venv/bin/ruff check --fix .

typecheck:
	.venv/bin/mypy

check: lint typecheck test

scan:
	.venv/bin/guardrail-auditor scan samples --fail-on NONE

docker:
	docker compose up --build
