"""Architecture guard: dependencies point inward.

entry points (api, dashboard, cli) -> services -> repositories port <- repositories -> db
domain (parsers, rules, scoring, explain) depends on nothing above it.
main.py is the composition root and is the only module allowed to wire repositories and\nadapters (the LLM client) in.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parents[1] / "src" / "guardrail_auditor"

HTTP = ("fastapi", "starlette")
DB = ("sqlalchemy", "guardrail_auditor.db")
OUTER = (
    "guardrail_auditor.api",
    "guardrail_auditor.dashboard",
    "guardrail_auditor.cli",
    "guardrail_auditor.main",
    "guardrail_auditor.auth",
    "guardrail_auditor.web",
)

LAYERS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    # layer: (module paths relative to the package, forbidden import prefixes)
    "domain": (
        ("parsers", "rules", "scoring.py", "explain.py"),
        HTTP
        + DB
        + OUTER
        + ("pydantic", "guardrail_auditor.services", "guardrail_auditor.repositories"),
    ),
    "services": (
        ("services",),
        HTTP
        + DB
        + OUTER
        + (
            "guardrail_auditor.repositories",
            # services depend on the LLMParser port, never on an adapter
            "guardrail_auditor.adapters",
            # services depend on the ExplainProvider protocol, never on a concrete provider
            "guardrail_auditor.explain.TemplateExplainProvider",
        ),
    ),
    "repositories": (("repositories",), HTTP + OUTER),
    "db": (("db",), HTTP + OUTER + ("guardrail_auditor.repositories",)),
    "entry points": (
        ("api", "dashboard", "cli.py"),
        DB + ("guardrail_auditor.repositories", "guardrail_auditor.adapters"),
    ),
    # outbound adapters (LLM clients) implement service ports; only main.py wires them in
    "adapters": (
        ("adapters",),
        HTTP + DB + OUTER + ("guardrail_auditor.repositories", "pydantic"),
    ),
    "dashboard": (("dashboard",), ("guardrail_auditor.api",)),
    "shared web": (
        ("web", "auth.py"),
        ("guardrail_auditor.api", "guardrail_auditor.dashboard") + DB,
    ),
}


def imported_modules(source: str) -> set[str]:
    """Every absolute module a source file imports (including TYPE_CHECKING blocks)."""
    modules: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            modules.add(node.module)
            modules.update(f"{node.module}.{alias.name}" for alias in node.names)
    return modules


def _files(roots: tuple[str, ...]) -> list[Path]:
    files: list[Path] = []
    for root in roots:
        path = PACKAGE / root
        files.extend(sorted(path.rglob("*.py")) if path.is_dir() else [path])
    return files


def _violations(roots: tuple[str, ...], forbidden: tuple[str, ...]) -> list[str]:
    found: list[str] = []
    for path in _files(roots):
        for module in sorted(imported_modules(path.read_text(encoding="utf-8"))):
            if any(module == f or module.startswith(f + ".") for f in forbidden):
                found.append(f"{path.relative_to(PACKAGE)} imports {module}")
    return found


@pytest.mark.parametrize("layer", list(LAYERS))
def test_layer_dependencies_point_inward(layer: str) -> None:
    roots, forbidden = LAYERS[layer]
    assert _files(roots), f"no modules found for layer {layer}"
    assert _violations(roots, forbidden) == []


def test_only_repositories_and_db_import_sqlalchemy() -> None:
    allowed = {"repositories", "db"}
    offenders = [
        f"{path.relative_to(PACKAGE)}"
        for path in sorted(PACKAGE.rglob("*.py"))
        if path.relative_to(PACKAGE).parts[0] not in allowed
        and any(
            m == "sqlalchemy" or m.startswith("sqlalchemy.")
            for m in imported_modules(path.read_text(encoding="utf-8"))
        )
    ]
    assert offenders == []


def test_checker_detects_forbidden_imports() -> None:
    source = "import sqlalchemy.orm\nfrom fastapi import Request\nfrom guardrail_auditor.db import models\n"
    modules = imported_modules(source)
    assert {"sqlalchemy.orm", "fastapi", "guardrail_auditor.db"} <= modules
    assert imported_modules("from . import sibling\n") == set()
