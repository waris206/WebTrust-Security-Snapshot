"""Risk scoring and finding helpers for passive website security audits."""

from __future__ import annotations

from collections import Counter
from typing import Any

Finding = dict[str, Any]

SEVERITY_WEIGHTS = {
    "Critical": 30,
    "High": 20,
    "Medium": 10,
    "Low": 4,
    "Info": 0,
}

GRADE_THRESHOLDS = (
    (90, "A"),
    (80, "B"),
    (70, "C"),
    (60, "D"),
    (0, "F"),
)


def create_finding(
    title: str,
    severity: str,
    evidence: str,
    risk: str,
    remediation: str,
    category: str = "General",
) -> Finding:
    """Create a normalized finding dictionary."""
    if severity not in SEVERITY_WEIGHTS:
        raise ValueError(f"Unsupported severity: {severity}")
    return {
        "title": title,
        "severity": severity,
        "category": category,
        "evidence": evidence,
        "risk": risk,
        "remediation": remediation,
    }


def calculate_score(findings: list[Finding]) -> int:
    """Calculate a 0-100 score from normalized findings."""
    penalty = sum(SEVERITY_WEIGHTS.get(item.get("severity", "Info"), 0) for item in findings)
    return max(0, 100 - penalty)


def grade_for_score(score: int) -> str:
    """Return an A-F grade for a score."""
    for threshold, grade in GRADE_THRESHOLDS:
        if score >= threshold:
            return grade
    return "F"


def severity_summary(findings: list[Finding]) -> dict[str, int]:
    """Count findings by severity, including zero-value severities."""
    counts = Counter(item.get("severity", "Info") for item in findings)
    return {severity: counts.get(severity, 0) for severity in SEVERITY_WEIGHTS}


def top_recommendations(findings: list[Finding], limit: int = 3) -> list[Finding]:
    """Return the highest-impact recommended fixes."""
    order = {severity: idx for idx, severity in enumerate(SEVERITY_WEIGHTS)}
    actionable = [item for item in findings if item.get("severity") != "Info"]
    return sorted(actionable, key=lambda item: order.get(item.get("severity", "Info"), 99))[:limit]


def build_risk_result(findings: list[Finding]) -> dict[str, Any]:
    """Build the score, grade, summary, and top fixes for a completed scan."""
    score = calculate_score(findings)
    return {
        "score": score,
        "grade": grade_for_score(score),
        "severity_summary": severity_summary(findings),
        "top_recommendations": top_recommendations(findings),
    }

