# WebTrust Security Snapshot

Repository: [waris206/WebTrust-Security-Snapshot](https://github.com/waris206/WebTrust-Security-Snapshot)

A safe, non-invasive website/domain security audit platform built with Python FastAPI, SQLite, and a simple HTML/CSS/JS dashboard. It checks public DNS, HTTPS, SSL/TLS certificates, email authentication, and HTTP security headers, then generates Markdown and PDF reports.

![Dashboard screenshot](webtrust_snapshot/sample_reports/dashboard-results-screenshot.png)

## Authorized Use Disclaimer

Use this tool only for domains, websites, and infrastructure you own or are explicitly authorized to assess. It does not perform exploit checks, brute force, directory enumeration, default credential testing, vulnerability exploitation, or aggressive port scanning.

## Quick Start

```bash
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r webtrust_snapshot/requirements.txt
python -m uvicorn webtrust_snapshot.main:app --host 127.0.0.1 --port 8000 --reload
```

Open `http://127.0.0.1:8000/`.

Linux/macOS activation:

```bash
source .venv/bin/activate
```

## Tests

```bash
python -m pytest webtrust_snapshot/tests
```

## Included Sample

- [Markdown sample](webtrust_snapshot/sample_reports/example.com-sample.md)
- [PDF sample](webtrust_snapshot/sample_reports/example.com-sample.pdf)
- [Dashboard screenshot](webtrust_snapshot/sample_reports/dashboard-results-screenshot.png)

Example sample summary:

```text
Target: example.com
Score: 40/100
Grade: F
Findings: 10
```

## API

- `POST /scan`
- `GET /scans`
- `GET /scans/{scan_id}`
- `GET /reports/{scan_id}/markdown`
- `GET /reports/{scan_id}/pdf`

See [webtrust_snapshot/README.md](webtrust_snapshot/README.md) for full installation, usage, safety model, and development details.

