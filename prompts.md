# prompts.md: AI Prompt Audit Log

Project: Enterprise Security Guardrail Auditor (Python, FastAPI, SQLite, dashboard)
Candidate: Aseem Wangoo
AI tool (same tool end-to-end): Grok Bot (Assignment)
Timer started: 2026-12-16 15:27 IST

This file is written and maintained by the AI, not by the candidate. One entry per prompt the
candidate sent, in order. Every entry records the exact prompt, why it was sent, and what the AI
did, including failures and fixes.

## Entry format

~~~markdown
### Entry <N> | Phase <X> | Elapsed <H:MM>
- Tool: <AI tool and mode>
- Prompt: <exact prompt text as sent>
- Purpose: <intended outcome>
- Result / iteration notes: <what the AI produced, what failed, what was fixed, tests run>
~~~

> Pre-timer note: before sending the kickoff prompt, the candidate used the same tool to read the
> challenge brief and draft a build plan. No code or repo files were written before the timer.

---

## Phase 0: Kickoff and setup

### Entry 1 | Phase 0 | Elapsed 0:00
- Tool: Grok Bot (Assignment), Lead Architect mode
- Prompt:

~~~text
Lead Architect mode: ON. We are building a Python-based, API-first Enterprise Security Guardrail Auditor using a free database and a dashboard.

Rules:
● No Manual Edits: You provide all logic and fixes. I will not edit any code.
● Audit Log: You must maintain a file named prompts.md. After every turn, update that file (or
provide the text block) with the prompt I just used.
● Time-Check: Start a timer. Goal is an MVP in 4-6 hours (Max window: 16h). Report 'Elapsed
Time' at the end of every response. Acknowledge and let's start.
~~~

- Purpose: Required first message. Sets the rules (no manual edits, audit log in prompts.md,
  elapsed-time reporting) and starts the 4-6 hour MVP timer (16h max).
- Result / iteration notes: Acknowledged the three rules and started the timer at 15:27 IST.
  Confirmed the target repo (private, empty, branch main) and the architecture from the build
  plan: parsers → normalised Resource model → rule registry → scorer → SQLite → FastAPI + dashboard.

### Entry 2 | Phase 0 → 5 | Elapsed 0:01 (work through 0:18)
- Tool: Grok Bot (Assignment)
- Prompt:

~~~text
keep the files in the documents/assignments
~~~

- Purpose: Tell the AI where the project lives: the local clone at
  `~/Documents/assignments/enterprise-security-guardrail-auditor` on the candidate's Mac.
- Result / iteration notes: The AI built the full MVP in that folder, following the build plan.
  - **Setup:** Python 3.12 venv with uv. Iteration: the first install failed because uv could not
    write to the user cache (`Permission denied` on `~/.cache/uv`); re-ran with a temporary cache
    directory and it succeeded.
  - **Parsers (Phase 1):** probed python-hcl2 8.2 output first and found it keeps the quotes on
    string literals and adds `__is_block__` keys, so the Terraform parser unquotes values and drops
    metadata. CloudFormation loader supports short-form intrinsics (`!Ref`, `!GetAtt`, `!Sub`...)
    and JSON. Source line numbers are recorded for every resource.
  - **Rules (Phase 1/4):** registry pattern with 13 rules: public S3 (ACL, bucket policy, Public
    Access Block), open SSH, open RDP / all ports, open DB ports, S3 encryption, versioning,
    access logging, unencrypted EBS/RDS, public RDS, wildcard IAM, hardcoded secrets (redacted),
    CloudTrail multi-region/logging, required tags.
  - **Scoring, storage, API (Phase 2):** Risk Score `round(100 × (1 − e^(−points/25)))` with weights
    10/7/4/1, grades A-F, CRITICAL caps the grade at D. SQLite via SQLAlchemy 2.0. FastAPI endpoints
    `/health`, `POST/GET /api/v1/scans`, `GET /api/v1/scans/{id}`, explain endpoint, `GET /api/v1/rules`.
    API-key header auth, sliding-window rate limit, upload size limits, JSON request logging.
  - **Dashboard (Phase 3):** `/dashboard` with Risk Score gauge, severity bar chart, history line
    chart, findings table with remediation, recent scans and an upload form. Demo scans of the four
    samples are seeded on first start.
  - **Hardening (Phase 4):** CLI (`guardrail-auditor scan`) with CI exit codes, Dockerfile,
    docker-compose, Makefile, GitHub Actions CI, `.env.example`, `.gitignore`.
  - **Tests:** first run 92 passed, 1 failed (`GA-IAM-001-inline.tf`): HCL string literals keep
    escaped quotes (`\"`), so the inline IAM policy JSON did not parse. Fixed by un-escaping before
    JSON/regex parsing; re-run 93 passed.
  - **Lint/type checks:** ruff reported 20 issues (mostly long fixture lines in tests and one
    SIM108). Applied ruff format, rewrote the if/else as a ternary, allowed long lines only in
    tests. mypy strict reported 1 error (a variable reused with two types in `rules/s3.py`); renamed
    it. Final: ruff clean, ruff format clean, mypy strict clean (33 files).
  - **Smoke test:** ran uvicorn locally: `/health` 200, API without key 401, multipart scan of both
    insecure samples → score 100 / F with 42 findings, `/dashboard` 200, `/docs` 200. Secure samples
    score 0 / A. A headless-Chrome dashboard screenshot came out blank, so no screenshot was committed.
  - **Docs (Phase 5):** README, `TAG_SUMMARY.md`, `CLEANUP_CONFIRMATION.md`, `docs/deck.md` (Marp deck).
  - Docker was not test-built because the Docker daemon was not running on the Mac.

---

## Follow-up: simpler start command

### Entry 3 | Phase Follow-up | Elapsed 1:34
- Tool: Grok Bot (Assignment)
- Prompt:

~~~text
can we improve the way the project starts? .venv/bin/uvicorn guardrail_auditor.main:create_app --factory --reload

is not good, keep it simple
~~~

- Purpose: Replace the long uvicorn factory command with a short, easy-to-remember start command.
- Result / iteration notes:
  - Added a `serve` subcommand to the CLI: `.venv/bin/guardrail-auditor serve` starts the API and
    dashboard on http://127.0.0.1:8000 and prints the dashboard and API docs URLs. Options:
    `--host`, `--port`, `--reload`.
  - With no arguments, `serve` is assumed, and `src/guardrail_auditor/__main__.py` was added, so
    `.venv/bin/python -m guardrail_auditor` also starts the app.
  - `make run` now runs `.venv/bin/guardrail-auditor serve --reload`.
  - README Quick start now shows `.venv/bin/guardrail-auditor serve` plus the shortcuts. The
    Dockerfile CMD and the `main.py` docstring now use the simple entry too. `docs/deck.md` had no
    start command, so it was unchanged.
  - Tests: 4 new tests for `serve` (defaults, no arguments, options, `__main__` present) with
    `uvicorn.run` mocked, so no port is bound. Iteration: one new test file failed to import
    because `import uvicorn` was inserted above `from __future__`; moved it. ruff flagged import
    order and an S104 "bind all interfaces" warning on the literal `0.0.0.0` in a test; fixed the
    import order and used `127.0.0.2` in that test.
  - Final checks: 97 passed, branch coverage 95.5%, ruff clean, ruff format clean, mypy strict clean.
  - Live check: `.venv/bin/guardrail-auditor serve --port 8777` → `/health` 200, `/dashboard` 200.
    `.venv/bin/python -m guardrail_auditor` → `/health` 200, `/dashboard` 200, `/docs` 200. Both
    servers were stopped afterwards.

## Bug-fix log

| # | Elapsed | Bug | Fix |
|---|---|---|---|
| 1 | 0:03 | uv install failed: no write access to `~/.cache/uv` | Used a temporary `UV_CACHE_DIR` |
| 2 | 0:12 | IAM inline policy with escaped JSON in HCL not detected | Un-escape `\"` before parsing; regression test `GA-IAM-001-inline.tf` |
| 3 | 0:13 | mypy: variable `pab` reused with two types | Renamed to `pab_config` |
| 4 | 0:13 | ruff E501/SIM108 | ruff format, ternary rewrite, E501 ignored for test fixtures only |


### Entry 4 | Phase Follow-up | Elapsed 1:42
- Tool: Grok Bot (Assignment)
- Prompt:

~~~text
which key is required for GA_API_KEY?

{"ts": "2026-12-16T11:35:54.884808+00:00", "level": "WARNING", "logger": "guardrail_auditor.app", "message": "GA_API_KEY is not set: API authentication is DISABLED (dev mode)"}

is this an LLM key? if yes which one
~~~

- Purpose: Understand the startup warning and whether GA_API_KEY needs a provider key.
- Result / iteration notes: Checked `.env.example`, `config.py` and `auth.py`. GA_API_KEY is not an
  LLM key. It is an optional shared secret that the app itself checks against the `X-API-Key`
  header. The candidate chooses the value. When it is unset, the API stays open and this warning
  is logged. No code changed.

## Running summary (AI updates on every turn)

- Total prompts so far: 4 (entry 1 is the exact required kickoff prompt)
- Tests: 97 passed; branch coverage 95.5% (gate 80%)
- Lint / types: ruff clean; mypy strict clean
- Confirmation: no manual code edits were made; one AI tool (Grok Bot) used throughout.
- Confirmation: no cloud resources or cloud accounts were created.

Elapsed Time: 1:42
