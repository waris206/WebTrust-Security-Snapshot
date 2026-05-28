"""Passive email authentication DNS checks."""

from __future__ import annotations

import dns.exception
import dns.resolver

from webtrust_snapshot.scanners.risk_engine import Finding, create_finding

COMMON_DKIM_SELECTORS = ("default", "google", "mail", "selector1", "selector2")


def _txt_values(name: str) -> list[str]:
    answers = dns.resolver.resolve(name, "TXT")
    values: list[str] = []
    for answer in answers:
        values.append("".join(part.decode("utf-8", errors="replace") for part in answer.strings))
    return values


def _safe_txt_values(name: str) -> list[str]:
    try:
        return _txt_values(name)
    except (dns.exception.DNSException, OSError):
        return []


def _safe_record_exists(name: str, record_type: str) -> bool:
    try:
        dns.resolver.resolve(name, record_type)
        return True
    except (dns.exception.DNSException, OSError):
        return False


def analyze_spf(spf_records: list[str], domain: str) -> list[Finding]:
    """Analyze SPF records for presence and obvious permissive policy."""
    findings: list[Finding] = []
    if not spf_records:
        return [
            create_finding(
                "Missing SPF record",
                "Medium",
                f"No SPF TXT record found for {domain}.",
                "Mail receivers have less information to reject spoofed sender hosts.",
                "Publish an SPF record listing authorized sending services and end with -all or ~all.",
                "Email Authentication",
            )
        ]

    if len(spf_records) > 1:
        findings.append(
            create_finding(
                "Multiple SPF records found",
                "Medium",
                " | ".join(spf_records),
                "Multiple SPF records can cause SPF evaluation errors.",
                "Consolidate SPF mechanisms into a single TXT record.",
                "Email Authentication",
            )
        )

    for record in spf_records:
        lowered = record.lower()
        if "+all" in lowered or lowered.endswith(" all"):
            findings.append(
                create_finding(
                    "SPF record is overly permissive",
                    "High",
                    record,
                    "An allow-all SPF policy permits any host to send mail for the domain.",
                    "Replace +all with a fail or soft-fail policy after confirming legitimate senders.",
                    "Email Authentication",
                )
            )
    return findings


def analyze_dmarc(dmarc_records: list[str], domain: str) -> list[Finding]:
    """Analyze DMARC records for policy strength and reporting."""
    if not dmarc_records:
        return [
            create_finding(
                "Missing DMARC record",
                "High",
                f"No DMARC TXT record found at _dmarc.{domain}.",
                "Domain spoofing is harder for receivers to detect without DMARC policy guidance.",
                "Publish a DMARC record and progress toward p=quarantine or p=reject.",
                "Email Authentication",
            )
        ]

    findings: list[Finding] = []
    record = dmarc_records[0]
    lowered = record.lower()
    if "p=none" in lowered:
        findings.append(
            create_finding(
                "DMARC policy is monitoring only",
                "Medium",
                record,
                "p=none collects reports but does not ask receivers to quarantine or reject spoofed mail.",
                "Move to p=quarantine or p=reject after reviewing report data.",
                "Email Authentication",
            )
        )
    elif "p=quarantine" in lowered:
        findings.append(
            create_finding(
                "DMARC policy is quarantine",
                "Info",
                record,
                "Quarantine is a protective DMARC policy, though reject is stronger.",
                "Consider p=reject when legitimate mail alignment is stable.",
                "Email Authentication",
            )
        )
    elif "p=reject" in lowered:
        findings.append(
            create_finding(
                "DMARC policy is reject",
                "Info",
                record,
                "Reject is the strongest common DMARC enforcement policy.",
                "Continue monitoring aggregate reports for deliverability issues.",
                "Email Authentication",
            )
        )
    else:
        findings.append(
            create_finding(
                "DMARC policy is unclear",
                "Medium",
                record,
                "A DMARC record without a clear p= policy may not guide receivers correctly.",
                "Set p=none, p=quarantine, or p=reject explicitly.",
                "Email Authentication",
            )
        )

    if "rua=" not in lowered:
        findings.append(
            create_finding(
                "DMARC aggregate reporting is not configured",
                "Low",
                record,
                "Without rua reporting, owners lose visibility into DMARC alignment failures.",
                "Add a rua mailto destination that is monitored by the domain owner or mail provider.",
                "Email Authentication",
            )
        )
    return findings


def check_email_auth(domain: str, include_dkim: bool = True) -> tuple[list[Finding], dict[str, object]]:
    """Check SPF, DMARC, MX, and common DKIM selector DNS records."""
    findings: list[Finding] = []
    details: dict[str, object] = {}

    txt_records = _safe_txt_values(domain)
    spf_records = [record for record in txt_records if record.lower().startswith("v=spf1")]
    details["spf_records"] = spf_records
    findings.extend(analyze_spf(spf_records, domain))

    dmarc_records = [record for record in _safe_txt_values(f"_dmarc.{domain}") if record.lower().startswith("v=dmarc1")]
    details["dmarc_records"] = dmarc_records
    findings.extend(analyze_dmarc(dmarc_records, domain))

    mx_exists = _safe_record_exists(domain, "MX")
    details["mx_exists"] = mx_exists
    if not mx_exists:
        findings.append(
            create_finding(
                "No MX records found",
                "Low",
                f"No MX records were found for {domain}.",
                "Domains that send or receive mail usually need explicit MX records.",
                "Add MX records if the domain is intended to receive email.",
                "Email Authentication",
            )
        )

    dkim_found: list[str] = []
    if include_dkim:
        for selector in COMMON_DKIM_SELECTORS:
            name = f"{selector}._domainkey.{domain}"
            if _safe_record_exists(name, "TXT"):
                dkim_found.append(selector)
        details["dkim_selectors_found"] = dkim_found
        if not dkim_found:
            findings.append(
                create_finding(
                    "No common DKIM selectors found",
                    "Info",
                    f"Checked selectors: {', '.join(COMMON_DKIM_SELECTORS)}.",
                    "DKIM may still exist under a custom selector; common selectors were not detected.",
                    "Confirm the active mail provider's DKIM selector and publish DKIM TXT records.",
                    "Email Authentication",
                )
            )

    return findings, details

