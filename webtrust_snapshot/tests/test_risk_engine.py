from webtrust_snapshot.scanners.risk_engine import build_risk_result, create_finding


def test_risk_score_and_grade() -> None:
    findings = [
        create_finding("Missing DMARC", "High", "none", "spoofing", "add dmarc"),
        create_finding("Missing CAA", "Low", "none", "issuance", "add caa"),
    ]

    result = build_risk_result(findings)

    assert result["score"] == 76
    assert result["grade"] == "C"
    assert result["severity_summary"]["High"] == 1
    assert result["top_recommendations"][0]["title"] == "Missing DMARC"

