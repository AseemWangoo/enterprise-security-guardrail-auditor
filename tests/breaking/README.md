# Breaking tests

Adversarial inputs and a runner that try to break the Guardrail Auditor.

    .venv/bin/python tests/breaking/run_breaking.py

- `inputs/` holds the crafted Terraform / CloudFormation files (generated inputs such as huge files,
  binary and latin-1 bytes are built by the runner).
- `run_breaking.py` sends every case through the FastAPI TestClient with its own temporary SQLite
  file, so a running local server and its database are never touched. Slow inputs run in a
  subprocess with a timeout.
- `RESULTS.md` / `results.json` hold the latest results. PASS = behaved as expected, FAIL = bug
  found, NOTE = known limitation or design choice.
- The runner is not collected by the normal `pytest` run (it is not named `test_*.py`).
