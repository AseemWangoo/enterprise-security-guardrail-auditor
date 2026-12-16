# Enterprise Security Guardrail Auditor

An API-first Python service that scans **Terraform** and **AWS CloudFormation** for high-risk
misconfigurations (public S3 buckets, SSH open to the internet, unencrypted storage, wildcard IAM
and more), stores every scan in **SQLite**, and shows a visual **Risk Score dashboard**.

Built for the Andela 2026 New Hire Challenge (Project 2) as a "vibe coding" exercise: the
candidate acted as architect, one AI tool wrote every line, and every instruction is logged in
[`prompts.md`](prompts.md).

> Dashboard: run the app and open http://127.0.0.1:8000/dashboard. Demo scans of the four
> sample files are loaded on first start, so the insecure samples show up as grade F (score
> 98-99) and the secure samples as grade A (score 0).

## Why this project

Misconfigured infrastructure-as-code is one of the most common causes of cloud data exposure.
Catching it **before deploy** is cheap; catching it after a breach is not. This auditor gives
platform and security teams one API (and a CLI for CI pipelines) that turns IaC files into a
ranked, explainable list of findings with remediation and compliance mappings.

## Features

- **Parsers** for Terraform HCL2 (python-hcl2) and CloudFormation YAML/JSON (including short-form
  intrinsics such as `!Ref`, `!GetAtt`, `!Sub`). Both normalise into one `Resource` model.
- **13 guardrail rules** defined as data plus a check function (registry pattern), each with
  severity, remediation and framework tags (CIS AWS, SOC 2, NIST, PCI-DSS).
- **Risk Score** 0-100 and an A-F grade (formula below).
- **SQLite persistence** via SQLAlchemy 2.0 (scans and findings tables).
- **REST API** (FastAPI) with OpenAPI docs at `/docs`, API-key auth, rate limiting, upload size
  limits and structured JSON request logging.
- **Dashboard** (Jinja2 + Chart.js): Risk Score gauge, findings-by-severity chart, Risk Score
  history, findings table with remediation, recent scans, and a file upload form.
- **CLI** for CI/CD: `guardrail-auditor scan <paths> --fail-on HIGH` returns a non-zero exit code.
- **Explain layer**: deterministic offline explanations per finding, with secret redaction, behind
  a provider interface so an LLM provider can be added without touching scoring.

## Rules

| ID | Severity | What it flags |
|---|---|---|
| GA-S3-001 | CRITICAL | Public S3 bucket: public ACL, wildcard-principal bucket policy, or Public Access Block not fully enabled |
| GA-NET-001 | CRITICAL | Security group allows SSH (22) from 0.0.0.0/0 or ::/0 |
| GA-DATA-002 | CRITICAL | RDS instance is publicly accessible |
| GA-IAM-001 | CRITICAL | IAM policy allows Action `*` on Resource `*` |
| GA-NET-002 | HIGH | RDP (3389) or all ports open to the internet |
| GA-NET-003 | HIGH | Database ports (1433, 1521, 3306, 5432, 6379, 27017) open to the internet |
| GA-DATA-001 | HIGH | Unencrypted EBS volume, RDS instance or RDS cluster |
| GA-SEC-001 | HIGH | Possible hardcoded secret (secret-like attribute with a literal value, or an AWS access key ID). Values are always redacted |
| GA-S3-002 | MEDIUM | S3 bucket has no explicit server-side encryption |
| GA-LOG-001 | MEDIUM | CloudTrail not multi-region, or logging disabled |
| GA-S3-003 | LOW | S3 versioning not enabled |
| GA-S3-004 | LOW | S3 access logging not enabled (buckets that receive other buckets' logs are exempt) |
| GA-TAG-001 | LOW | Required tags missing (default `Owner`, `Environment`; set `GA_REQUIRED_TAGS`) |

Supported resource shapes include `aws_security_group` inline ingress, `aws_security_group_rule`,
`aws_vpc_security_group_ingress_rule`, the split S3 resources (`aws_s3_bucket_acl`,
`aws_s3_bucket_public_access_block`, `aws_s3_bucket_policy`, encryption, versioning, logging), and
the CloudFormation equivalents. The live catalogue is at `GET /api/v1/rules`.

## Quick start

Requirements: Python 3.11+. Python 3.12 is the version used for development, CI and
Docker (pinned in `.python-version`).

~~~bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
export GA_API_KEY=change-me        # optional; without it the API runs in open dev mode
.venv/bin/guardrail-auditor serve
~~~

That one command starts the API and the dashboard. Equivalent shortcuts:

~~~bash
make run                                  # same as above, with --reload
.venv/bin/python -m guardrail_auditor      # no arguments means 'serve'
.venv/bin/guardrail-auditor serve --port 8080 --reload
~~~

Then open:

- Dashboard: http://127.0.0.1:8000/dashboard
- API docs (Swagger UI): http://127.0.0.1:8000/docs
- Health: http://127.0.0.1:8000/health

With Docker (optional): `docker compose up --build`.

Make targets: `make install`, `make run`, `make test`, `make lint`, `make typecheck`, `make check`.

## API usage

All `/api/v1` endpoints need the `X-API-Key` header when `GA_API_KEY` is set.

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness and database check |
| POST | `/api/v1/scans` | Scan files (multipart `files` field, or JSON body). Returns the scan with findings |
| GET | `/api/v1/scans` | List scans, newest first (`limit`, `offset`) |
| GET | `/api/v1/scans/{id}` | Scan detail with findings |
| GET | `/api/v1/scans/{id}/findings/{finding_id}/explain` | Plain-English explanation of one finding |
| GET | `/api/v1/rules`, `/api/v1/rules/{rule_id}` | Rule catalogue |
| GET | `/dashboard`, `/dashboard/scans/{id}` | Risk Score dashboard |

~~~bash
# Multipart upload of several files
curl -s -H "X-API-Key: $GA_API_KEY" \
  -F "files=@samples/insecure.tf" -F "files=@samples/insecure_cfn.yaml" -F "name=demo" \
  http://127.0.0.1:8000/api/v1/scans

# JSON body
curl -s -H "X-API-Key: $GA_API_KEY" -H "Content-Type: application/json" \
  -d '{"name": "inline", "files": [{"filename": "main.tf", "content": "resource \"aws_s3_bucket\" \"b\" { acl = \"public-read\" }"}]}' \
  http://127.0.0.1:8000/api/v1/scans
~~~

Error handling: 401 bad or missing key, 413 file over the size limit, 415 unsupported content
type, 422 validation errors or no parseable file, 429 rate limit. A scan where only some files
fail to parse is stored, with the parse errors listed in `errors`.

### CLI

~~~bash
.venv/bin/guardrail-auditor scan samples/insecure.tf             # exit 1: HIGH+ findings
.venv/bin/guardrail-auditor scan infra/ --fail-on CRITICAL --json # JSON report for pipelines
~~~

Exit codes: 0 passed, 1 findings at or above `--fail-on`, 2 nothing could be parsed.

## Risk Score

~~~text
points = sum of finding weights   CRITICAL 10 · HIGH 7 · MEDIUM 4 · LOW 1
score  = round(100 × (1 − e^(−points / 25)))        0 findings → 0, saturates at 100
grade  = A ≤ 10 < B ≤ 25 < C ≤ 45 < D ≤ 65 < F
         any CRITICAL finding caps the grade at D (one public bucket can never be a "C")
~~~

The curve rises fast for the first serious findings and flattens near 100, so a single critical
issue scores 33 (grade D after the cap) and the insecure samples score 98-99 (grade F). Scoring
is deterministic: the explain layer never changes it.

## Architecture

~~~text
Upload / path (.tf, .yaml, .yml, .json, .template)
   -> POST /api/v1/scans   (API key, rate limit, size limits)
   -> parsers/  detect Terraform vs CloudFormation -> normalised Resource list
   -> rules/    registry of 13 rules -> Findings (severity, resource, remediation, frameworks)
   -> scoring   points -> Risk Score 0-100 + grade
   -> db/       SQLite: scans 1-* findings
   -> GET /api/v1/scans/{id}   and   /dashboard (gauge, severity chart, history, table)
~~~

~~~text
src/guardrail_auditor/
  # Entry points (HTTP and CLI): call services only
  main.py            FastAPI app factory and composition root (wires repositories into services)
  api/               scans.py, rules.py, health.py, schemas.py, deps.py (ScanService dependency),
                     forms.py (multipart limits)
  dashboard/         routes.py, templates/dashboard.html
  cli.py             guardrail-auditor command
  auth.py            API-key check (constant-time compare) and sliding-window rate limiter
  # Services: use cases, no HTTP and no SQLAlchemy
  services/          scans.py (ScanService, analyse_uploads/analyse_paths), ports.py
                     (ScanRepository and LLMParser protocols), router.py (deterministic vs
                     LLM routing), models.py (plain dataclass views)
  # Adapters: outbound clients that implement service ports, wired in main.py
  adapters/          llm_openai.py (OpenAI-compatible chat-completions client, stdlib only)
  # Repositories: the only layer that talks to the database
  repositories/      scans.py (SqlScanRepository, Database)
  db/                models.py (ORM), session.py (engine and session factory)
  # Domain: pure, no HTTP and no database
  parsers/           terraform.py, cloudformation.py, models.py, llm_output.py (validates LLM JSON)
  rules/             registry.py, helpers.py, policies.py, s3.py, network.py, data.py, iam.py, general.py
  scoring.py         Risk Score and grade
  explain.py         Explain provider protocol, offline template provider, redaction
  # Shared
  config.py          Settings from GA_* environment variables and an optional .env
  logging_config.py  JSON log formatter
samples/             insecure.tf, secure.tf, insecure_cfn.yaml, secure_cfn.yaml
tests/               parsers, rules, scoring, API, dashboard, CLI, config/auth/logging
~~~

Dependencies point inward: entry points -> services -> repository port, implemented by
repositories -> db. The domain imports none of them. `tests/test_architecture.py` fails the build if
the domain imports FastAPI, Starlette, SQLAlchemy or the db package, or if services import HTTP
or database code.

### Optional LLM path and the router

The deterministic parsers, rules and scoring stay the source of truth. A rule-based router in
`services/router.py` tries the deterministic parser first for every uploaded file and only sends
a file to the LLM parser when the LLM is enabled and the deterministic path cannot cope:

| Route | Reason | When |
|-------|--------|------|
| deterministic | `parsed` | The deterministic parser handled the file (always the case with the LLM off) |
| llm | `unsupported_file_type` | The extension is not .tf/.tf.json/.yaml/.yml/.json/.template |
| llm | `parse_error` | The file failed to parse, or is not Terraform/CloudFormation |
| llm | `unresolved_references` | Only with `GA_LLM_ROUTE_UNRESOLVED=true`: Terraform with module calls or var/local/data/module references |
| deterministic | `<reason>; llm_failed` | The LLM failed, timed out, was over the size limit or returned invalid JSON; the deterministic result (or today's parse error) is kept |
| deterministic | `unresolved_references; llm_failed` | Also when the LLM answered but no resource survived the evidence check: the deterministic parse of that file is kept |
| llm | `<reason>; llm_empty_result` | The file could not be parsed deterministically (`parse_error` or `unsupported_file_type`) and the LLM returned no resources, or none survived the evidence check. The file is an **error**, reported like any other parse error |

The LLM must return strict JSON
(`{"resources": [{"type", "name", "format", "properties", "snippet"}]}`), which is validated into
the same `Resource` objects, so the same rules and scoring apply. Content is redacted before it is
sent. A scan never fails because the LLM failed. Each file summary in `GET /api/v1/scans/{id}`
carries `route` and `route_reason`, and the dashboard lists them under Findings. With
`GA_LLM_ENABLED` unset, unsupported files are still rejected exactly as before (422 from the API,
an error from the CLI). The CLI always uses the deterministic path.

#### Guardrails on LLM answers

An LLM answer is a claim, not a parse, so three guardrails keep it from making a file look safer
than it is:

1. **Verbatim evidence.** Every resource must carry a `snippet`: text copied from the file. The
   snippet is checked against the text that was actually sent to the model (the redacted file).
   Normalisation is minimal: CRLF and CR line endings become LF, and whitespace around the whole
   snippet is ignored. Inner spacing, indentation, letter case and quotes must match exactly, so a
   paraphrased or partial snippet does not count. A resource whose snippet is missing, blank or
   not found is dropped. The snippet is also looked up in the original file; that match is not
   required, because a snippet may quote a redaction marker such as `[REDACTED]`, but when it is
   found it gives the line number in the original. Otherwise the line comes from the redacted
   text, which has the same line layout. The number of dropped resources is stored per file as
   `dropped_resources`, and `route_reason` gets a note such as
   `parse_error; dropped 2 unverified llm resources (1 snippet not in input, 1 missing snippet)`.
2. **Unverified results.** Every file routed to the LLM is marked `verified: false` in its file
   summary (deterministic files are `verified: true`), including an LLM-routed file that ended as
   an `llm_empty_result` error. The scan detail reports `unverified_files` (how many files the LLM
   handled) and `provisional: true` when that count is above zero. The score and grade are still
   computed the same way from the findings, but when a scan is provisional the dashboard shows a
   "Provisional score" warning next to the Risk Score, adds a "provisional" label to the grade,
   puts an "Unverified (LLM)" badge on each LLM-routed file, and replaces "No findings. This
   configuration passes every guardrail." with a note that the result is not a verified pass. So
   an LLM-routed file with no findings never looks like a clean A pass. The grade letter itself is
   not changed, because findings from LLM-extracted resources are still real findings and a
   capped or altered grade would hide them. The scan list (`GET /api/v1/scans`) is unchanged.
   Scans stored before this change have no `verified` key; they are read as verified unless their
   route is `llm`.
3. **Empty LLM result.** When the deterministic parser could not read a file (`parse_error`, and
   also `unsupported_file_type`, where nothing was parsed either) and the LLM result has zero
   resources after validation and snippet filtering, the file is an error: route `llm`,
   `route_reason` ending in `llm_empty_result`, and an error such as
   `broken.tf: llm_empty_result (the LLM extracted no verifiable resources)`. It is listed in the
   scan's `errors` and shown under "Parse errors", like other parse errors, and if no file in the
   scan could be parsed the API returns 422. For `unresolved_references` the deterministic parser
   did read the file, so an empty LLM result keeps that deterministic result instead
   (`unresolved_references; llm_failed`).

These fields are additions only: `verified` and `dropped_resources` on each file summary, and
`unverified_files` and `provisional` on the scan detail. With the LLM off, every file is
deterministic and verified, `provisional` is false, and scores are unchanged.

#### Provenance of resources and findings

The deterministic rules score every resource the same way, whatever produced it. The LLM only
supplies resources for files the deterministic parser cannot read. To make that visible, each
`Resource` has `extracted_by` (`"deterministic"` or `"llm"`, default `"deterministic"`), set to
`"llm"` in `parsers/llm_output.py`. `rules.evaluate()` copies it to `Finding.source`, which is
stored in a new `findings.source` column and returned on every finding in the API. Each scan also
stores `llm_resource_count`, the number of resources the LLM extracted, returned in the scan
detail (`GET /api/v1/scans/{id}`). Provenance never changes the score or grade; a test compares
the same resources marked deterministic and marked llm.

The dashboard puts an "LLM-extracted" badge on findings whose source is `llm`, and shows a summary
line above the findings table with the LLM-extracted resource count. An existing
`data/guardrail.db` created before these columns were added no longer has to be deleted: it is
upgraded automatically at startup (see "Database schema upgrades" below).

#### Database schema upgrades

`SQLAlchemy`'s `create_all()` creates missing tables but never alters existing ones. So after
`create_all()`, startup runs an explicit schema check in `db/schema.py`:

1. It inspects the live tables. If a missing column has a known additive upgrade, the SQLite file
   is first backed up with SQLite's online backup API to `<file>.bak-<YYYYmmdd-HHMMSS>` next to
   it (an existing backup is never overwritten). Then the missing columns are added with
   `ALTER TABLE ... ADD COLUMN` and their defaults, in one transaction, and the added columns are
   logged. The known upgrades are `findings.source TEXT NOT NULL DEFAULT 'deterministic'` and
   `scans.llm_resource_count INTEGER NOT NULL DEFAULT 0`. Existing rows get the defaults.
2. It compares every ORM table and column with the live schema again. If a table or column is
   still missing, or the file's `PRAGMA user_version` is newer than this version supports, it
   raises `SchemaMismatchError`. The check for unfixable problems happens before any change, so
   the database is left untouched. The message names the database path and the missing items, and
   says to back up and delete the file or point `GA_DATABASE_URL` at a new file.
3. It records the schema version in `PRAGMA user_version` (currently 1), so future upgrades can
   be ordered.

Tables are never dropped or recreated, and rows are never deleted. `guardrail-auditor serve`
runs this check before starting the server and exits with code 3 and the message (no traceback)
on a mismatch. The `scan` command does not use the database. The check runs whenever the database
is opened, including under `--reload`.

Adding a rule is one decorated function: `@register(id=..., severity=..., resource_types=...)`
returning a list of messages. Tests require each rule to have a failing and a passing fixture.

## Configuration

Settings come from `GA_*` environment variables. An optional `.env` file in the working
directory (see `.env.example`; it is gitignored) is also read, using pydantic-settings. Real
environment variables take precedence over `.env`, and `.env` takes precedence over the defaults.
Each variable is resolved on its own, so the LLM key lookup still tries `GA_LLM_API_KEY` first
and then `OPENAI_API_KEY`, checking the environment before `.env` for each name.

| Variable | Default | Notes |
|---|---|---|
| `GA_API_KEY` | unset | When unset the API is open (dev mode) and a warning is logged |
| `GA_DATABASE_URL` | `sqlite:///./data/guardrail.db` | Any SQLAlchemy URL works; SQLite is the free-tier default |
| `GA_RATE_LIMIT_PER_MINUTE` | 30 | Scan requests per client IP per minute (0 disables) |
| `GA_MAX_UPLOAD_BYTES` | 1000000 | Per file |
| `GA_MAX_FILES` | 20 | Per scan |
| `GA_SEED_DEMO` | true | Scan the files in `samples/` when the database is empty |
| `GA_SAMPLES_DIR` | `samples` | |
| `GA_REQUIRED_TAGS` | `Owner,Environment` | Used by GA-TAG-001 |
| `GA_LOG_LEVEL` | `INFO` | |
| `GA_LLM_ENABLED` | false | Turns on the LLM parsing path (needs an API key; otherwise it stays off and a warning is logged) |
| `GA_LLM_PROVIDER` | `openai-compatible` | The only provider today; works with OpenAI and OpenAI-compatible servers (Ollama, LM Studio, vLLM) |
| `GA_LLM_MODEL` | `gpt-4o-mini` | |
| `GA_LLM_BASE_URL` | `https://api.openai.com/v1` | For a local server, for example `http://localhost:11434/v1` |
| `GA_LLM_API_KEY` | unset | Read from the environment or `.env` (falls back to `OPENAI_API_KEY`); never logged |
| `GA_LLM_TIMEOUT_SECONDS` | 20 | Per LLM call |
| `GA_LLM_MAX_INPUT_BYTES` | 100000 | Larger files are not sent to the LLM |
| `GA_LLM_ROUTE_UNRESOLVED` | false | Also send Terraform with unresolved references or modules to the LLM |

See `.env.example`. No secrets are stored in the repository.

## Testing and quality gates

~~~bash
.venv/bin/pytest --cov      # 260 tests, 96.93% branch coverage (gate: 80%)
.venv/bin/ruff check . && .venv/bin/ruff format --check .
.venv/bin/mypy              # strict mode
~~~

GitHub Actions (`.github/workflows/ci.yml`) runs ruff, mypy, pytest with coverage, and a
self-check that the secure samples pass and the insecure sample fails.

## How this was built

- **Vibe coding:** the candidate wrote no code. One AI tool, Grok Bot, generated every file
  (code, tests, configs, README, deck and `prompts.md`) end to end.
- **Audit log:** every prompt is recorded in [`prompts.md`](prompts.md), starting with the
  exact required kickoff prompt, with elapsed time per entry.
- **Timer:** started 2026-12-16 15:27 IST. See `prompts.md` for elapsed time.
- **No cloud:** everything runs locally (SQLite). See [`CLEANUP_CONFIRMATION.md`](CLEANUP_CONFIRMATION.md).
- **Tagle Tag:** The Navigator. See [`TAG_SUMMARY.md`](TAG_SUMMARY.md) and the profile
  [docs/tagle-profile.pdf](docs/tagle-profile.pdf).

## Limitations and next steps

- Static analysis only: Terraform variables, locals, modules and `count`/`for_each` are not
  evaluated (computed values are treated as unknown, not as failures). Scanning `terraform show
  -json` plan output would close that gap.
- AWS only today; Azure (Bicep/ARM) and GCP rule packs would plug into the same registry.
- Rule suppression / waivers with expiry, and per-team rule overrides.
- Policy-as-code export (OPA/Rego) and SARIF output for GitHub code scanning.
- OIDC/SSO instead of a shared API key, and authentication on the dashboard (today it is a
  read-only local UI).
- Optional LLM explanations (Ollama or an API model) behind the existing provider interface, with
  redaction and evaluation. (LLM parsing for files the deterministic parser cannot handle is
  already available behind `GA_LLM_ENABLED`; an evaluation set for its accuracy is a next step.)
