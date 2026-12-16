"""Risk Score: 0 (no risk found) to 100 (maximum risk), plus an A-F grade.

points = sum(weight[severity] for each finding), weights CRITICAL 10, HIGH 7, MEDIUM 4, LOW 1
score  = round(100 * (1 - exp(-points / 25)))   (0 findings -> 0, saturates towards 100)
grade  = A <= 10 < B <= 25 < C <= 45 < D <= 65 < F; any CRITICAL finding caps the grade at D.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass

from guardrail_auditor.rules.registry import Finding, Severity

SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 10,
    Severity.HIGH: 7,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
}
SCALE = 25.0
GRADE_BANDS: tuple[tuple[int, str], ...] = ((10, "A"), (25, "B"), (45, "C"), (65, "D"), (100, "F"))


@dataclass(frozen=True)
class RiskScore:
    score: int
    grade: str
    points: int
    counts: dict[str, int]


def score_from_points(points: int) -> int:
    if points <= 0:
        return 0
    return min(100, round(100 * (1 - math.exp(-points / SCALE))))


def grade_for(score: int, has_critical: bool = False) -> str:
    grade = "F"
    for upper, letter in GRADE_BANDS:
        if score <= upper:
            grade = letter
            break
    if has_critical and grade in {"A", "B", "C"}:
        grade = "D"
    return grade


def score_findings(findings: Sequence[Finding]) -> RiskScore:
    counts = {severity.value: 0 for severity in Severity}
    points = 0
    for finding in findings:
        counts[finding.severity.value] += 1
        points += SEVERITY_WEIGHTS[finding.severity]
    score = score_from_points(points)
    return RiskScore(
        score=score,
        grade=grade_for(score, has_critical=counts[Severity.CRITICAL.value] > 0),
        points=points,
        counts=counts,
    )
