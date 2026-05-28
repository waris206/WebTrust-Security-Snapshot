"""PDF report generation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

from webtrust_snapshot.config import APP_NAME


def _para(text: str, style: ParagraphStyle) -> Paragraph:
    return Paragraph(text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"), style)


def write_pdf_report(scan: dict[str, Any], output_path: Path) -> Path:
    """Write a PDF report to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    styles = getSampleStyleSheet()
    title = styles["Title"]
    heading = styles["Heading2"]
    body = styles["BodyText"]
    small = ParagraphStyle("Small", parent=body, fontSize=8, leading=10, textColor=colors.HexColor("#334155"))

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=letter,
        rightMargin=0.65 * inch,
        leftMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
    )
    story = [
        _para(APP_NAME, title),
        _para(f"Target: {scan['target']} | Score: {scan['score']}/100 | Grade: {scan['grade']}", body),
        _para(f"Scan ID: {scan['scan_id']} | Timestamp: {scan['timestamp']}", small),
        Spacer(1, 0.2 * inch),
        _para("Authorized Use Notice", heading),
        _para(
            "This report is intended for authorized defensive review. Checks are passive and limited to public DNS, HTTPS, TLS certificate metadata, email authentication records, and HTTP response headers.",
            body,
        ),
        Spacer(1, 0.15 * inch),
        _para("Top Recommended Fixes", heading),
    ]

    recommendations = scan.get("top_recommendations", [])
    if recommendations:
        for item in recommendations:
            story.append(_para(f"{item['severity']}: {item['title']} - {item['remediation']}", body))
    else:
        story.append(_para("No high-priority fixes were identified.", body))

    story.extend([Spacer(1, 0.15 * inch), _para("Findings", heading)])
    for finding in scan.get("findings", []):
        story.extend(
            [
                _para(f"{finding['severity']}: {finding['title']}", styles["Heading3"]),
                _para(f"Category: {finding.get('category', 'General')}", small),
                _para(f"Evidence: {finding['evidence']}", body),
                _para(f"Risk: {finding['risk']}", body),
                _para(f"Remediation: {finding['remediation']}", body),
                Spacer(1, 0.1 * inch),
            ]
        )

    story.extend(
        [
            _para("Safe Scanning Scope", heading),
            _para(
                "No exploit checks, brute force, directory enumeration, default credential testing, or aggressive port scanning were performed.",
                body,
            ),
        ]
    )
    doc.build(story)
    return output_path

