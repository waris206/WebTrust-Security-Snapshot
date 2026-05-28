"""Markdown report generation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from webtrust_snapshot.config import APP_NAME


def render_markdown_report(scan: dict[str, Any]) -> str:
    """Render a scan dictionary as a Markdown report."""
    lines = [
        f"# {APP_NAME}",
        "",
        f"**Target:** {scan['target']}",
        f"**Scan ID:** {scan['scan_id']}",
        f"**Timestamp:** {scan['timestamp']}",
        f"**Scan Type:** {scan['scan_type'].title()}",
        f"**Status:** {scan['status']}",
        f"**Score:** {scan['score']}/100",
        f"**Grade:** {scan['grade']}",
        "",
        "## Authorized Use Notice",
        "",
        "This report is intended for authorized defensive review by the domain or website owner. "
        "The checks are passive and limited to public DNS, HTTPS, TLS certificate metadata, email authentication records, and HTTP response headers.",
        "",
        "## Severity Summary",
        "",
    ]
    for severity, count in scan.get("severity_summary", {}).items():
        lines.append(f"- **{severity}:** {count}")

    lines.extend(["", "## Top Recommended Fixes", ""])
    recommendations = scan.get("top_recommendations", [])
    if recommendations:
        for item in recommendations:
            lines.append(f"- **{item['title']}** ({item['severity']}): {item['remediation']}")
    else:
        lines.append("- No high-priority fixes were identified.")

    lines.extend(["", "## Findings", ""])
    findings = scan.get("findings", [])
    if not findings:
        lines.append("No findings were generated.")
    for index, finding in enumerate(findings, start=1):
        lines.extend(
            [
                f"### {index}. {finding['title']}",
                "",
                f"- **Severity:** {finding['severity']}",
                f"- **Category:** {finding.get('category', 'General')}",
                f"- **Evidence:** {finding['evidence']}",
                f"- **Risk:** {finding['risk']}",
                f"- **Remediation:** {finding['remediation']}",
                "",
            ]
        )

    lines.extend(
        [
            "## Safe Scanning Scope",
            "",
            "This audit does not perform exploit checks, brute force, directory enumeration, vulnerability exploitation, default credential testing, or aggressive port scanning.",
            "",
        ]
    )
    return "\n".join(lines)


def write_markdown_report(scan: dict[str, Any], output_path: Path) -> Path:
    """Write a Markdown report to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_markdown_report(scan), encoding="utf-8")
    return output_path

