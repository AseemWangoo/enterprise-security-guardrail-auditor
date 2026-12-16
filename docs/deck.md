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
Upload (.tf .yaml .json)
  → POST /api/v1/scans  (API key · rate limit · size limits)
  → Parsers: Terraform (python-hcl2) | CloudFormation (YAML/JSON + !Ref tags)
  → one normalised Resource model
  → Rules engine (registry, 13 rules) → Findings
  → Scorer → Risk Score + grade
  → SQLite (scans 1-* findings)
  → GET /api/v1/scans/{id} · /dashboard · CLI exit codes for CI
~~~

Python 3.12 · FastAPI · SQLAlchemy 2 · SQLite · Jinja2 + Chart.js · pytest · ruff · mypy --strict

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

## How it was built

- **One AI tool end to end** (Grok Bot). **Zero manual edits**: code, tests, configs, docs and this
  deck were all generated.
- **`prompts.md` audit log**: the exact kickoff prompt first, then every instruction with elapsed time.
- **Quality gates run by the AI:** 93 tests, ~96% branch coverage, ruff clean, mypy strict clean.
- **Time:** MVP built in well under the 4-6 hour goal (timer started 15:27 IST; see `prompts.md`).
- Tagle Tag: *Navigator with an Architect edge*.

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

## Next steps

- Scan `terraform show -json` plans to resolve variables and modules.
- More rule packs: Azure (Bicep/ARM), GCP, Kubernetes.
- Waivers with expiry, per-team overrides, policy-as-code (OPA/Rego) export.
- SARIF output and a GitHub Action for pull-request annotations.
- OIDC/SSO auth, dashboard auth, and an SDK for platform teams.
- Optional LLM explanations behind the existing provider interface, with evaluation.

**Thank you.** Repo: github.com/AseemWangoo/enterprise-security-guardrail-auditor
