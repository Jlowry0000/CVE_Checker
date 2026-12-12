# Contributing

## Getting started

```bash
uv venv .venv --python 3.12
uv pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

## Development workflow

1. Create a branch.
2. Make your change and add or update tests.
3. Run the full local gate:
   ```bash
   make lint       # ruff
   make security   # bandit + pip-audit
   make test       # pytest
   ```
4. Open a pull request. CI runs the same checks plus a container build/scan.

## Standards

* **Type hints** on all public functions; **docstrings** on modules and public
  functions (Google style).
* **Formatting/lint:** `ruff` with the project configuration (`pyproject.toml`).
* **Tests:** new behaviour needs a test. Prefer fast unit tests; use
  `httpx.MockTransport` for outbound calls — never hit the network in tests.
* **Security:** no secrets in code or tests; validate all external input; keep
  the upstream allowlist intact.
* **Migrations:** schema changes require an Alembic revision
  (`make revision m="..."`).

## Commit messages

Use concise, imperative subject lines (e.g. "Add finding severity filter").
