"""Passive HTTP security header checks."""

from __future__ import annotations

from typing import Mapping

import requests

from webtrust_snapshot.config import REQUEST_TIMEOUT_SECONDS
from webtrust_snapshot.scanners.risk_engine import Finding, create_finding

REQUIRED_HEADERS: dict[str, tuple[str, str, str]] = {
    "Strict-Transport-Security": (
        "High",
        "Missing HSTS allows browsers to retry insecure HTTP in some situations.",
        "Serve Strict-Transport-Security with an appropriate max-age after HTTPS is stable.",
    ),
    "Content-Security-Policy": (
        "Medium",
        "Missing CSP increases exposure to cross-site scripting impact.",
        "Add a Content-Security-Policy tailored to the site's script, style, image, and frame needs.",
    ),
    "X-Frame-Options": (
        "Medium",
        "Missing frame protection can increase clickjacking exposure.",
        "Set X-Frame-Options to DENY or SAMEORIGIN, or use CSP frame-ancestors.",
    ),
    "X-Content-Type-Options": (
        "Low",
        "Browsers may MIME-sniff responses without this header.",
        "Set X-Content-Type-Options: nosniff.",
    ),
    "Referrer-Policy": (
        "Low",
        "Referrer data may leak more URL detail than intended.",
        "Set a restrictive Referrer-Policy such as strict-origin-when-cross-origin.",
    ),
    "Permissions-Policy": (
        "Low",
        "Browser features may be available to pages or frames that do not need them.",
        "Set Permissions-Policy to explicitly allow only required browser capabilities.",
    ),
}


def normalize_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return headers keyed case-insensitively with original values preserved."""
    return {key.lower(): value for key, value in headers.items()}


def analyze_security_headers(headers: Mapping[str, str]) -> list[Finding]:
    """Analyze HTTP response headers and return findings."""
    normalized = normalize_headers(headers)
    findings: list[Finding] = []

    for header, (severity, risk, remediation) in REQUIRED_HEADERS.items():
        value = normalized.get(header.lower())
        if not value:
            findings.append(
                create_finding(
                    title=f"Missing {header}",
                    severity=severity,
                    evidence=f"{header} was not present in the HTTP response.",
                    risk=risk,
                    remediation=remediation,
                    category="HTTP Headers",
                )
            )

    hsts = normalized.get("strict-transport-security")
    if hsts and "max-age=0" in hsts.replace(" ", "").lower():
        findings.append(
            create_finding(
                title="HSTS is disabled",
                severity="High",
                evidence=f"Strict-Transport-Security: {hsts}",
                risk="A max-age of 0 disables HSTS protection in browsers.",
                remediation="Set a positive HSTS max-age after validating HTTPS across the site.",
                category="HTTP Headers",
            )
        )

    csp = normalized.get("content-security-policy", "")
    if csp and ("'unsafe-inline'" in csp or "*" in csp.split()):
        findings.append(
            create_finding(
                title="Content-Security-Policy appears permissive",
                severity="Low",
                evidence=f"Content-Security-Policy: {csp}",
                risk="Permissive CSP directives reduce the protection offered by the policy.",
                remediation="Remove broad wildcards and unsafe inline allowances where practical.",
                category="HTTP Headers",
            )
        )

    for disclosure_header in ("Server", "X-Powered-By"):
        value = normalized.get(disclosure_header.lower())
        if value:
            findings.append(
                create_finding(
                    title=f"Information disclosure via {disclosure_header}",
                    severity="Info",
                    evidence=f"{disclosure_header}: {value}",
                    risk="Technology banners can help attackers fingerprint software stacks.",
                    remediation=f"Reduce or remove {disclosure_header} where supported by the platform.",
                    category="HTTP Headers",
                )
            )

    return findings


def check_http_headers(target: str) -> tuple[list[Finding], dict[str, str]]:
    """Fetch the target over HTTPS and analyze passive security headers."""
    url = f"https://{target}"
    try:
        response = requests.get(
            url,
            timeout=REQUEST_TIMEOUT_SECONDS,
            allow_redirects=True,
            headers={"User-Agent": "WebTrust-Security-Snapshot/1.0"},
        )
    except requests.RequestException as exc:
        return [
            create_finding(
                title="Unable to fetch HTTPS headers",
                severity="Medium",
                evidence=str(exc),
                risk="Header posture could not be verified from a normal HTTPS request.",
                remediation="Confirm the site is reachable over HTTPS and rerun the audit.",
                category="HTTP Headers",
            )
        ], {}

    findings = analyze_security_headers(response.headers)
    return findings, dict(response.headers)

