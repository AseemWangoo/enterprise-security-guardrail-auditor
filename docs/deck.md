---
marp: true
theme: default
paginate: true
title: Enterprise Security Guardrail Auditor
---

# Enterprise Security Guardrail Auditor

**Scan IaC. Score the risk. Fix it before deploy.**

Aseem Wangoo · Andela 2026 New Hire Challenge, Project 2 · 16 Dec 2026

*Vibe coding: I was the architect; one AI tool was the engineer.*

---

## The problem

- Misconfigured infrastructure-as-code is a leading cause of cloud data exposure:
  public S3 buckets, SSH open to the world, unencrypted databases, admin IAM policies.
- Regulated B2B clients need **evidence**: what was checked, what failed, how it maps to CIS / SOC 2.
- Reviews by hand do not scale with every pull request.

---

## The solution

- **Input:** Terraform (.tf) and CloudFormation (YAML/JSON) via API, dashboard upload or CLI.
- **Output:** findings with severity, location, remediation and framework tags, plus a
  **Risk Score 0-100** and **grade A-F**.
- **Demo:** `samples/insecure.tf` → **99 / F**, 23 findings (public S3, open SSH, public RDS,
  wildcard IAM...). `samples/secure.tf` → **0 / A**, no findings.
- Dashboard at `/dashboard`: Risk Score gauge, severity chart, history trend, findings table.

---

## Architecture

~~~text
Upload (.tf .yaml .json) · or other files when the optional LLM path is on
  → POST /api/v1/scans  (API key · rate limit · size limits)
  → Router: deterministic parser first, LLM only if it cannot read the file (opt-in)
  → Parsers: Terraform (python-hcl2) | CloudFormation (YAML/JSON + !Ref tags)
  → one normalised Resource model
  → Rules engine (registry, 13 rules) → Findings
  → Scorer → Risk Score + grade
  → SQLite (scans 1-* findings)
  → GET /api/v1/scans/{id} · /dashboard · CLI exit codes for CI
~~~

**Layered:** routes (API, dashboard, CLI) → services → repository port → SQLite/SQLAlchemy.
The domain (parsers, rules, scoring) is pure; architecture tests enforce the layers.

Python 3.12 (`.python-version`) · FastAPI · SQLAlchemy 2 · SQLite · Jinja2 + Chart.js ·
pytest · ruff · mypy --strict · settings from `GA_*` variables and an optional `.env`

---

## Rules and the Risk Score

| Severity | Rules |
|---|---|
| CRITICAL (10) | Public S3 · SSH open to world · Public RDS · IAM `*:*` |
| HIGH (7) | RDP/all ports open · DB ports open · Unencrypted EBS/RDS · Hardcoded secrets |
| MEDIUM (4) | No explicit S3 encryption · CloudTrail single-region / off |
| LOW (1) | S3 versioning · S3 access logging · Required tags |

**score = round(100 × (1 − e^(−points/25)))** · A ≤ 10 · B ≤ 25 · C ≤ 45 · D ≤ 65 · F
Any CRITICAL finding caps the grade at D. Deterministic and explainable.

---

## Optional LLM path and the router

- **Deterministic first:** the rule-based router tries the deterministic parser for every file.
- **LLM is opt-in** (`GA_LLM_ENABLED`, off by default) and only used when the deterministic
  parser cannot cope: unsupported file types, parse errors, or (with
  `GA_LLM_ROUTE_UNRESOLVED`) Terraform with unresolved references or modules.
- **Fallback:** if the LLM fails, times out, is over the size limit or returns invalid JSON, the
  deterministic result (or today's parse error) is kept. A scan never fails because of the LLM.
- **Redaction:** secrets are redacted before content is sent. Works with any OpenAI-compatible
  server. The CLI always uses the deterministic path.
- Each file summary shows `route` and `route_reason`.

---

## Guardrails on LLM answers

- **Verbatim evidence:** every LLM resource must quote a `snippet` found in the text sent to the
  model. Only line endings and surrounding whitespace are tolerated. Resources that fail are
  dropped and counted (`dropped_resources`).
- **Unverified / provisional:** every LLM-routed file is marked unverified. A scan with one is
  `provisional`; the dashboard shows an "Unverified (LLM)" badge, a warning by the Risk Score
  and a "provisional" label on the grade, so it never looks like a clean A pass.
- **Empty result = error:** for a file that failed to parse or has an unsupported type, an LLM
  result with no verified resources is an error (`llm_empty_result`), reported like other parse
  errors.

---

## Provenance

- The deterministic rules score **all** resources. The LLM only supplies resources for files the
  deterministic parser cannot read.
- `Resource.extracted_by` and `Finding.source` record `deterministic` or `llm`.
- The dashboard shows an **"LLM-extracted"** badge on those findings and a summary line with
  `llm_resource_count` above the findings table; the API returns both.
- **Scoring is unaffected by provenance:** a test compares the same resources marked
  deterministic and llm and gets the same score and grade.

---

## Database schema upgrades at startup

- `create_all()` never alters existing tables, so older databases could fail with
  "no such column".
- At startup, missing columns with a known upgrade are added with **additive**
  `ALTER TABLE ... ADD COLUMN` (with defaults), after a backup
  (`<file>.bak-<timestamp>`). `PRAGMA user_version` records the schema version.
- If something cannot be upgraded, startup fails with a clear `SchemaMismatchError`;
  `serve` exits with **code 3** instead of a later raw SQL error.
- Tables are never dropped or recreated, and **data is never deleted**.

---

## How it was built

- **One AI tool end to end** (Grok Bot). **Zero manual edits**: code, tests, configs, docs and this
  deck were all generated.
- **`prompts.md` audit log**: the exact kickoff prompt first, then every instruction with elapsed time.
- **Quality gates run by the AI:** 260 tests, 96.93% branch coverage, ruff clean, mypy strict
  clean; breaking suite 87 PASS / 0 FAIL / 6 NOTE (93 checks).
- **Time:** MVP built in well under the 4-6 hour goal (timer started 15:27 IST; see `prompts.md`).
- Tagle Tag: *The Navigator* (AI Operator, profile confidence 95/100; see `TAG_SUMMARY.md`).

---

## Results and lessons

- **Guardrails for AI-assisted development work:** strict typing, linting and a fail-and-pass
  fixture per rule caught real issues (python-hcl2 v8 keeps string quotes; escaped JSON inside HCL).
- **Architect first:** a normalised resource model made two IaC languages one rules problem.
- **Keep AI out of the scoring path:** explanations are optional and redacted; scores stay
  reproducible for audits.
- **Productivity:** the AI handled boilerplate and test breadth; the human time went into scope,
  rules and review.

---

## Limits

- **Static analysis only:** Terraform variables, locals, modules and `count`/`for_each` are not
  evaluated; values hidden behind them can look clean (breaking-suite NOTEs T01, T03, C04).
- Secret detection is heuristic (NOTE B14). The dashboard is a read-only local UI without auth
  (NOTE A05). The score curve means 11 LOW findings grade C, not B (NOTE S03).
- **The LLM path has not been tested against a real model:** its tests use a fake LLM. Its
  accuracy still needs an evaluation set.
- AWS only today; no migrations beyond the additive startup upgrade.

---

## Next steps

- Scan `terraform show -json` plans to resolve variables and modules.
- More rule packs: Azure (Bicep/ARM), GCP, Kubernetes.
- Waivers with expiry, per-team overrides, policy-as-code (OPA/Rego) export.
- SARIF output and a GitHub Action for pull-request annotations.
- OIDC/SSO auth, dashboard auth, and an SDK for platform teams.
- Optional LLM explanations behind the existing provider interface, with evaluation, and an
  evaluation set for the LLM parsing path.

**Thank you.** Repo: github.com/AseemWangoo/enterprise-security-guardrail-auditor
