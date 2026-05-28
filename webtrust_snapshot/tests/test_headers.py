from webtrust_snapshot.scanners.headers import analyze_security_headers


def test_missing_security_headers_are_reported() -> None:
    findings = analyze_security_headers({"Server": "ExampleServer"})
    titles = {finding["title"] for finding in findings}

    assert "Missing Strict-Transport-Security" in titles
    assert "Missing Content-Security-Policy" in titles
    assert "Information disclosure via Server" in titles


def test_weak_hsts_is_high_severity() -> None:
    findings = analyze_security_headers(
        {
            "Strict-Transport-Security": "max-age=0",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=()",
        }
    )

    assert any(item["title"] == "HSTS is disabled" and item["severity"] == "High" for item in findings)

