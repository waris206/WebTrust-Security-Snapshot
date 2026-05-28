"""Passive DNS security checks."""

from __future__ import annotations

import dns.exception
import dns.resolver

from webtrust_snapshot.scanners.risk_engine import Finding, create_finding

DANGLING_CNAME_HINTS = (
    "azurewebsites.net",
    "cloudapp.net",
    "github.io",
    "herokuapp.com",
    "netlify.app",
    "pages.dev",
    "readthedocs.io",
    "s3.amazonaws.com",
)


def _resolve(domain: str, record_type: str):
    return dns.resolver.resolve(domain, record_type)


def _answer_text(answer: object) -> str:
    """Return resolver answer text for real dnspython answers or simple test doubles."""
    to_text = getattr(answer, "to_text", None)
    return to_text() if callable(to_text) else str(answer)


def check_dns_security(domain: str) -> tuple[list[Finding], dict[str, object]]:
    """Check passive DNS security posture without probing third-party services."""
    findings: list[Finding] = []
    details: dict[str, object] = {}

    try:
        ns_answers = _resolve(domain, "NS")
        ns_records = sorted(str(answer.target).rstrip(".") for answer in ns_answers)
        details["ns_records"] = ns_records
    except (dns.exception.DNSException, OSError) as exc:
        ns_records = []
        details["ns_records"] = []
        findings.append(
            create_finding(
                "Unable to resolve NS records",
                "Medium",
                str(exc),
                "Authoritative nameserver configuration could not be confirmed.",
                "Verify the domain has valid authoritative NS records at the registrar and zone.",
                "DNS Security",
            )
        )

    if not ns_records:
        findings.append(
            create_finding(
                "No NS records found",
                "High",
                f"No NS records were found for {domain}.",
                "Domains without NS records may fail to resolve reliably.",
                "Configure authoritative nameservers for the domain.",
                "DNS Security",
            )
        )

    try:
        caa_answers = _resolve(domain, "CAA")
        caa_records = [_answer_text(answer) for answer in caa_answers]
        details["caa_records"] = caa_records
    except (dns.exception.DNSException, OSError):
        caa_records = []
        details["caa_records"] = []
        findings.append(
            create_finding(
                "CAA record is missing",
                "Low",
                f"No CAA records were found for {domain}.",
                "Without CAA, any public CA may be able to issue certificates for the domain.",
                "Publish CAA records authorizing only the certificate authorities you use.",
                "DNS Security",
            )
        )

    dnssec_indicators: dict[str, bool] = {"DNSKEY": False, "DS": False}
    for record_type in dnssec_indicators:
        try:
            _resolve(domain, record_type)
            dnssec_indicators[record_type] = True
        except (dns.exception.DNSException, OSError):
            dnssec_indicators[record_type] = False
    details["dnssec_indicators"] = dnssec_indicators
    if not any(dnssec_indicators.values()):
        findings.append(
            create_finding(
                "DNSSEC indicators not detected",
                "Info",
                "No DNSKEY or DS records were detected from the resolver.",
                "DNSSEC helps protect DNS responses from tampering when correctly deployed.",
                "Consider DNSSEC if supported by the registrar, DNS host, and operational process.",
                "DNS Security",
            )
        )

    try:
        cname_answers = _resolve(domain, "CNAME")
        cname_targets = [str(answer.target).rstrip(".") for answer in cname_answers]
    except (dns.exception.DNSException, OSError):
        cname_targets = []
    details["cname_targets"] = cname_targets
    for target in cname_targets:
        lowered = target.lower()
        if any(hint in lowered for hint in DANGLING_CNAME_HINTS):
            findings.append(
                create_finding(
                    "CNAME points to a managed hosting platform",
                    "Info",
                    f"{domain} CNAME -> {target}",
                    "Managed platform CNAMEs should be periodically reviewed for ownership and lifecycle hygiene.",
                    "Confirm the target is actively owned in the relevant hosting platform account.",
                    "DNS Security",
                )
            )

    return findings, details
