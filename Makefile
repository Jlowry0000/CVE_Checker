.PHONY: install install-dev test lint security run migrate revision docker-build

PY ?= .venv/bin/python

install:
	uv pip install -r requirements.txt

install-dev:
	uv pip install -r requirements-dev.txt

test:
	$(PY) -m pytest

lint:
	$(PY) -m ruff check app tests

security:
	$(PY) -m bandit -r app
	$(PY) -m pip-audit

run:
	CVECHK_DEV_AUTH_ENABLED=true $(PY) -m uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

migrate:
	$(PY) -m alembic upgrade head

revision:
	$(PY) -m alembic revision --autogenerate -m "$(m)"

docker-build:
	docker build -t cve-checker:local .
