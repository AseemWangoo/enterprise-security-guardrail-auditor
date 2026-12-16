"""Rule registry and evaluation engine.

Rules are plain data (id, title, severity, resource types, remediation, framework tags) plus a
check function. A check receives one resource and the scan context and returns one message per
problem it found (an empty list means the resource passes).
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum

from guardrail_auditor.config import DEFAULT_REQUIRED_TAGS
from guardrail_auditor.parsers.models import ExtractedBy, Resource

logger = logging.getLogger(__name__)


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}

ANY_RESOURCE = "*"


@dataclass
class ScanContext:
    """Everything a rule may need beyond the resource itself (e.g. related resources)."""

    resources: list[Resource]
    required_tags: tuple[str, ...] = DEFAULT_REQUIRED_TAGS

    def of_type(self, *types: str) -> list[Resource]:
        return [r for r in self.resources if r.type in types]


Check = Callable[[Resource, ScanContext], list[str]]


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    resource_types: tuple[str, ...]
    description: str
    remediation: str
    frameworks: tuple[str, ...]
    check: Check = field(repr=False, compare=False)

    def applies_to(self, resource: Resource) -> bool:
        return ANY_RESOURCE in self.resource_types or resource.type in self.resource_types


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity
    resource_type: str
    resource_name: str
    source_file: str
    line: int | None
    message: str
    remediation: str
    frameworks: tuple[str, ...]
    # Provenance of the resource this finding is about (never affects score or grade).
    source: ExtractedBy = "deterministic"


_REGISTRY: dict[str, Rule] = {}


def register(
    *,
    id: str,
    title: str,
    severity: Severity,
    resource_types: Iterable[str],
    description: str,
    remediation: str,
    frameworks: Iterable[str] = (),
) -> Callable[[Check], Check]:
    """Decorator that registers a check function as a rule."""

    def decorator(check: Check) -> Check:
        if id in _REGISTRY:
            raise ValueError(f"Duplicate rule id: {id}")
        _REGISTRY[id] = Rule(
            id=id,
            title=title,
            severity=severity,
            resource_types=tuple(resource_types),
            description=description,
            remediation=remediation,
            frameworks=tuple(frameworks),
            check=check,
        )
        return check

    return decorator


def all_rules() -> list[Rule]:
    return sorted(_REGISTRY.values(), key=lambda r: (SEVERITY_ORDER[r.severity], r.id))


def get_rule(rule_id: str) -> Rule | None:
    return _REGISTRY.get(rule_id)


def evaluate(
    resources: list[Resource], required_tags: tuple[str, ...] = DEFAULT_REQUIRED_TAGS
) -> list[Finding]:
    """Run every registered rule against every applicable resource."""
    ctx = ScanContext(resources=resources, required_tags=required_tags)
    findings: list[Finding] = []
    for rule in all_rules():
        for resource in resources:
            if not rule.applies_to(resource):
                continue
            try:
                messages = rule.check(resource, ctx)
            except Exception:  # one rule must never fail the whole scan
                logger.exception("Rule %s failed on %s; skipping", rule.id, resource.address)
                continue
            for message in messages:
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        title=rule.title,
                        severity=rule.severity,
                        resource_type=resource.type,
                        resource_name=resource.name,
                        source_file=resource.source_file,
                        line=resource.line,
                        message=message,
                        remediation=rule.remediation,
                        frameworks=rule.frameworks,
                        source=resource.extracted_by,
                    )
                )
    findings.sort(
        key=lambda f: (SEVERITY_ORDER[f.severity], f.rule_id, f.source_file, f.resource_name)
    )
    return findings
