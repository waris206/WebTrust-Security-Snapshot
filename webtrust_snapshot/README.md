# WebTrust Security Snapshot

Repository: [waris206/WebTrust-Security-Snapshot](https://github.com/waris206/WebTrust-Security-Snapshot)

WebTrust Security Snapshot is a professional defensive website and domain security audit platform built with Python FastAPI, SQLite, and a no-framework HTML/CSS/JS dashboard. It performs safe, non-invasive checks for public DNS, HTTPS, SSL/TLS certificates, email authentication, and HTTP security headers, then generates Markdown and PDF reports.

![Dashboard screenshot](sample_reports/dashboard-results-screenshot.png)

## Authorized Use Disclaimer

Use this tool only for domains, websites, and infrastructure you own or are explicitly authorized to assess. WebTrust Security Snapshot does not perform exploit checks, brute force, directory enumeration, default credential testing, vulnerability exploitation, or aggressive port scanning. It is intended for defensive posture review using public records and normal HTTPS requests.

## Features

- SSL/TLS certificate existence, expiry, issuer, subject, self-signed, and hostname checks
- HTTP security header checks for HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy
- Information disclosure hints for `Server` and `X-Powered-By`
- SPF, DMARC, MX, and common DKIM selector checks with `dnspython`
- CAA, NS, DNSSEC indicator, and informational managed-platform CNAME checks
- Risk scoring from 0-100 with A-F grades
- Top 3 recommended fixes
- SQLite scan history
- Markdown and PDF report downloads
- Clean responsive dashboard with recent scan history

## Project Structure

```text
webtrust_snapshot/
├── main.py
├── config.py
├── requirements.txt
├── README.md
├── .env.example
├── scanners/
├── database/
├── reports/
├── static/
├── sample_reports/
└── tests/
```

## Installation

Python 3.10+ is required.

```bash
cd webtrust
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r webtrust_snapshot/requirements.txt
```

Linux/macOS activation:

```bash
source .venv/bin/activate
```

## Usage

Start the FastAPI app:

```bash
python -m uvicorn webtrust_snapshot.main:app --host 127.0.0.1 --port 8000 --reload
```

Open:

```text
http://127.0.0.1:8000/
```

Run tests:

```bash
python -m pytest webtrust_snapshot/tests
```

## API

### `POST /scan`

Request:

```json
{
  "target": "example.com",
  "scan_type": "full"
}
```

Response includes scan id, score, grade, findings, severity summary, top recommendations, and report paths.

### `GET /scans`

Returns recent scan history.

### `GET /scans/{scan_id}`

Returns one stored scan.

### `GET /reports/{scan_id}/markdown`

Downloads the Markdown report.

### `GET /reports/{scan_id}/pdf`

Downloads the PDF report.

## Sample Output

A generated `example.com` sample is included:

- [Markdown sample](sample_reports/example.com-sample.md)
- [PDF sample](sample_reports/example.com-sample.pdf)
- [Dashboard screenshot](sample_reports/dashboard-results-screenshot.png)

Example summary from the included sample:

```text
Target: example.com
Score: 40/100
Grade: F
Findings: 10
Top fixes:
- Missing Strict-Transport-Security
- Missing Content-Security-Policy
- Missing X-Frame-Options
```

## Configuration

Copy `.env.example` to `.env` if you want to override defaults:

```text
WEBTRUST_DATABASE=webtrust_snapshot/data/webtrust.sqlite3
WEBTRUST_REQUEST_TIMEOUT=8
WEBTRUST_TLS_TIMEOUT=8
WEBTRUST_NEAR_EXPIRY_DAYS=30
```

## Safety Model

WebTrust Security Snapshot performs only:

- Public DNS lookups
- One normal HTTPS request for headers
- TLS certificate retrieval and validation
- Email authentication TXT/MX lookups

It intentionally avoids:

- Exploit checks
- Brute force behavior
- Directory or file enumeration
- Default credential testing
- Port scanning
- Payload fuzzing
- Authentication bypass testing

## Development Notes

The scanner modules return normalized findings with:

- `title`
- `severity`
- `category`
- `evidence`
- `risk`
- `remediation`

The risk engine converts findings into a score, grade, severity summary, and top recommendations used by both reports and the dashboard.

