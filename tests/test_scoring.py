"""Risk Score formula tests."""

from __future__ import annotations

import pytest

from guardrail_auditor.rules import Severity
from guardrail_auditor.rules.registry import Finding
from guardrail_auditor.scoring import grade_for, score_findings, score_from_points


def finding(severity: Severity) -> Finding:
    return Finding(
        rule_id="GA-T",
        title="t",
        severity=severity,
        resource_type="x",
        resource_name="y",
        source_file="z.tf",
        line=1,
        message="m",
        remediation="r",
        frameworks=(),
    )


def test_no_findings_scores_zero_grade_a() -> None:
    risk = score_findings([])
    assert (risk.score, risk.grade, risk.points) == (0, "A", 0)
    assert risk.counts == {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}


def test_score_is_monotonic_and_bounded() -> None:
    scores = [score_from_points(p) for p in range(0, 400)]
    assert scores == sorted(scores)
    assert min(scores) == 0
    assert max(scores) == 100
    assert score_from_points(10_000) == 100


def test_weights() -> None:
    risk = score_findings(
        [
            finding(Severity.CRITICAL),
            finding(Severity.HIGH),
            finding(Severity.MEDIUM),
            finding(Severity.LOW),
        ]
    )
    assert risk.points == 10 + 7 + 4 + 1
    assert risk.score == score_from_points(22)


def test_critical_caps_grade_at_d() -> None:
    risk = score_findings([finding(Severity.CRITICAL)])
    assert risk.score < 46  # would be a C on score alone
    assert risk.grade == "D"


@pytest.mark.parametrize(
    "score, grade",
    [
        (0, "A"),
        (10, "A"),
        (11, "B"),
        (25, "B"),
        (26, "C"),
        (45, "C"),
        (46, "D"),
        (65, "D"),
        (66, "F"),
        (100, "F"),
    ],
)
def test_grade_bands(score: int, grade: str) -> None:
    assert grade_for(score) == grade


def test_single_low_is_grade_a() -> None:
    assert score_findings([finding(Severity.LOW)]).grade == "A"
