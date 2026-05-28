import dns.exception

from webtrust_snapshot.scanners import dns_security


class FakeTarget:
    def __init__(self, value: str) -> None:
        self.value = value

    def __str__(self) -> str:
        return self.value


class FakeAnswer:
    def __init__(self, target: str) -> None:
        self.target = FakeTarget(target)


def test_dns_security_reports_missing_caa(monkeypatch) -> None:
    def fake_resolve(domain: str, record_type: str):
        if record_type == "NS":
            return [FakeAnswer("ns1.example.net.")]
        raise dns.exception.DNSException("not found")

    monkeypatch.setattr(dns_security, "_resolve", fake_resolve)

    findings, details = dns_security.check_dns_security("example.com")

    assert details["ns_records"] == ["ns1.example.net"]
    assert any(item["title"] == "CAA record is missing" for item in findings)


def test_dns_security_flags_managed_platform_cname(monkeypatch) -> None:
    def fake_resolve(domain: str, record_type: str):
        if record_type == "NS":
            return [FakeAnswer("ns1.example.net.")]
        if record_type == "CAA":
            return ["0 issue letsencrypt.org"]
        if record_type == "CNAME":
            return [FakeAnswer("owner.github.io.")]
        raise dns.exception.DNSException("not found")

    monkeypatch.setattr(dns_security, "_resolve", fake_resolve)

    findings, details = dns_security.check_dns_security("docs.example.com")

    assert details["cname_targets"] == ["owner.github.io"]
    assert any(item["title"] == "CNAME points to a managed hosting platform" for item in findings)

