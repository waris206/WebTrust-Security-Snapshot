"""Passive SSL/TLS certificate checks."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import NameOID

from webtrust_snapshot.config import NEAR_EXPIRY_DAYS, TLS_TIMEOUT_SECONDS
from webtrust_snapshot.scanners.risk_engine import Finding, create_finding


def _format_name(name: x509.Name) -> str:
    return ", ".join(f"{attr.oid._name}={attr.value}" for attr in name)


def _certificate_dns_names(cert: x509.Certificate) -> list[str]:
    """Return DNS names from SAN, falling back to common name when SAN is absent."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = san.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        names = []
    if names:
        return names
    return [attr.value for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]


def _matches_hostname(pattern: str, hostname: str) -> bool:
    """Match a hostname against a certificate DNS pattern with basic wildcard support."""
    pattern = pattern.lower().rstrip(".")
    hostname = hostname.lower().rstrip(".")
    if pattern == hostname:
        return True
    if not pattern.startswith("*."):
        return False
    suffix = pattern[1:]
    return hostname.endswith(suffix) and hostname.count(".") == suffix.count(".")


def _hostname_in_certificate(cert: x509.Certificate, hostname: str) -> bool:
    """Return True when the hostname appears in the certificate DNS identities."""
    return any(_matches_hostname(name, hostname) for name in _certificate_dns_names(cert))


def check_ssl_tls(target: str, port: int = 443) -> tuple[list[Finding], dict[str, Any]]:
    """Connect once to HTTPS and evaluate the presented certificate."""
    findings: list[Finding] = []
    details: dict[str, Any] = {}

    try:
        context = ssl._create_unverified_context()
        with socket.create_connection((target, port), timeout=TLS_TIMEOUT_SECONDS) as sock:
            with context.wrap_socket(sock, server_hostname=target) as tls_sock:
                der_cert = tls_sock.getpeercert(binary_form=True)
    except OSError as exc:
        findings.append(
            create_finding(
                "Unable to establish HTTPS connection",
                "High",
                str(exc),
                "HTTPS availability or TLS configuration could not be verified.",
                "Confirm port 443 is reachable and a valid TLS service is configured.",
                "SSL/TLS",
            )
        )
        return findings, details

    if not der_cert:
        findings.append(
            create_finding(
                "No TLS certificate presented",
                "High",
                "The server did not provide a certificate.",
                "Clients cannot establish a trusted HTTPS session without a certificate.",
                "Install a trusted TLS certificate for the hostname.",
                "SSL/TLS",
            )
        )
        return findings, details

    cert = x509.load_der_x509_certificate(der_cert, default_backend())
    now = datetime.now(timezone.utc)
    expires = cert.not_valid_after_utc
    starts = cert.not_valid_before_utc
    days_remaining = (expires - now).days
    issuer = _format_name(cert.issuer)
    subject = _format_name(cert.subject)

    details.update(
        {
            "subject": subject,
            "issuer": issuer,
            "not_valid_before": starts.isoformat(),
            "not_valid_after": expires.isoformat(),
            "days_remaining": days_remaining,
            "serial_number": str(cert.serial_number),
        }
    )

    if expires < now:
        findings.append(
            create_finding(
                "TLS certificate is expired",
                "Critical",
                f"Expired on {expires.date().isoformat()}",
                "Expired certificates trigger browser warnings and break trust.",
                "Renew and deploy a valid certificate immediately.",
                "SSL/TLS",
            )
        )
    elif days_remaining <= NEAR_EXPIRY_DAYS:
        findings.append(
            create_finding(
                "TLS certificate expires soon",
                "Medium",
                f"Certificate expires in {days_remaining} days on {expires.date().isoformat()}",
                "Certificates near expiry can cause outages if renewal fails.",
                "Renew the certificate or verify automated renewal is working.",
                "SSL/TLS",
            )
        )

    if cert.issuer == cert.subject:
        findings.append(
            create_finding(
                "TLS certificate appears self-signed",
                "High",
                f"Issuer and subject are both {subject}",
                "Self-signed certificates are not trusted by normal browsers by default.",
                "Use a certificate issued by a trusted public CA for public websites.",
                "SSL/TLS",
            )
        )

    if not _hostname_in_certificate(cert, target):
        names = ", ".join(_certificate_dns_names(cert)) or "No DNS identities found"
        findings.append(
            create_finding(
                "TLS hostname mismatch",
                "High",
                f"Certificate DNS identities: {names}",
                "A hostname mismatch causes browser trust failures.",
                "Issue a certificate that includes this hostname in the SAN list.",
                "SSL/TLS",
            )
        )

    try:
        verify_context = ssl.create_default_context()
        with socket.create_connection((target, port), timeout=TLS_TIMEOUT_SECONDS) as sock:
            with verify_context.wrap_socket(sock, server_hostname=target):
                pass
    except ssl.SSLCertVerificationError as exc:
        findings.append(
            create_finding(
                "TLS certificate verification failed",
                "High",
                str(exc),
                "Browsers and clients may reject the HTTPS connection.",
                "Install a trusted certificate that matches the requested hostname.",
                "SSL/TLS",
            )
        )
    except OSError:
        pass

    return findings, details
