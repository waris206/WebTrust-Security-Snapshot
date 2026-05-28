from fastapi.testclient import TestClient

from webtrust_snapshot import main


def test_normalize_target_accepts_url() -> None:
    assert main.normalize_target("https://www.example.com/path") == "example.com"


def test_scan_endpoint_returns_scan(monkeypatch) -> None:
    def fake_run_scan(target: str, scan_type: str):
        return {
            "scan_id": "scan-1",
            "target": target,
            "timestamp": "2026-05-28T00:00:00+00:00",
            "status": "completed",
            "scan_type": scan_type,
            "score": 100,
            "grade": "A",
            "findings": [],
            "details": {},
            "severity_summary": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0},
            "top_recommendations": [],
        }

    monkeypatch.setattr(main, "run_scan", fake_run_scan)
    client = TestClient(main.app)

    response = client.post("/scan", json={"target": "example.com", "scan_type": "quick"})

    assert response.status_code == 200
    assert response.json()["target"] == "example.com"
    assert response.json()["grade"] == "A"

