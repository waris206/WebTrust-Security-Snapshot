from webtrust_snapshot.scanners.email_auth import analyze_dmarc, analyze_spf


def test_spf_allow_all_is_high_risk() -> None:
    findings = analyze_spf(["v=spf1 include:_spf.example.net +all"], "example.com")

    assert any(item["title"] == "SPF record is overly permissive" for item in findings)
    assert any(item["severity"] == "High" for item in findings)


def test_missing_dmarc_is_high_risk() -> None:
    findings = analyze_dmarc([], "example.com")

    assert findings[0]["title"] == "Missing DMARC record"
    assert findings[0]["severity"] == "High"


def test_dmarc_none_and_missing_rua_are_reported() -> None:
    findings = analyze_dmarc(["v=DMARC1; p=none"], "example.com")
    titles = {item["title"] for item in findings}

    assert "DMARC policy is monitoring only" in titles
    assert "DMARC aggregate reporting is not configured" in titles

