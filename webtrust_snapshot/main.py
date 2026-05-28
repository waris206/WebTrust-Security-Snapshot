"""FastAPI application for WebTrust Security Snapshot."""

from __future__ import annotations

import re
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from webtrust_snapshot.config import APP_NAME, APP_VERSION, REPORTS_DIR, STATIC_DIR
from webtrust_snapshot.database.operations import get_scan, init_db, insert_scan, list_scans
from webtrust_snapshot.reports.markdown_report import write_markdown_report
from webtrust_snapshot.reports.pdf_report import write_pdf_report
from webtrust_snapshot.scanners.dns_security import check_dns_security
from webtrust_snapshot.scanners.email_auth import check_email_auth
from webtrust_snapshot.scanners.headers import check_http_headers
from webtrust_snapshot.scanners.risk_engine import build_risk_result
from webtrust_snapshot.scanners.ssl_tls import check_ssl_tls

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9.-]+(?<!-)$")


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Initialize local SQLite storage during application startup."""
    init_db()
    yield


app = FastAPI(title=APP_NAME, version=APP_VERSION, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


class ScanRequest(BaseModel):
    """Incoming scan request."""

    target: str = Field(..., min_length=3, max_length=253)
    scan_type: Literal["quick", "full"] = "quick"


def normalize_target(raw_target: str) -> str:
    """Normalize a user supplied URL or domain into a hostname."""
    candidate = raw_target.strip().lower()
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    parsed = urlparse(candidate)
    host = parsed.hostname or ""
    if host.startswith("www."):
        host = host[4:]
    if not host or not DOMAIN_RE.match(host) or ".." in host:
        raise ValueError("Enter a valid domain name or website URL.")
    return host


def run_scan(target: str, scan_type: str) -> dict[str, Any]:
    """Run the passive scan modules and return a complete scan record."""
    scan_id = str(uuid.uuid4())
    timestamp = datetime.now(timezone.utc).isoformat()
    findings: list[dict[str, Any]] = []
    details: dict[str, Any] = {}

    tls_findings, tls_details = check_ssl_tls(target)
    header_findings, header_details = check_http_headers(target)
    email_findings, email_details = check_email_auth(target, include_dkim=scan_type == "full")
    dns_findings, dns_details = check_dns_security(target)

    findings.extend(tls_findings)
    findings.extend(header_findings)
    findings.extend(email_findings)
    findings.extend(dns_findings)
    details.update(
        {
            "tls": tls_details,
            "headers": header_details,
            "email": email_details,
            "dns": dns_details,
        }
    )

    risk = build_risk_result(findings)
    scan = {
        "scan_id": scan_id,
        "target": target,
        "timestamp": timestamp,
        "status": "completed",
        "scan_type": scan_type,
        "findings": findings,
        "details": details,
        **risk,
    }

    markdown_path = REPORTS_DIR / f"{scan_id}.md"
    pdf_path = REPORTS_DIR / f"{scan_id}.pdf"
    write_markdown_report(scan, markdown_path)
    write_pdf_report(scan, pdf_path)
    scan["markdown_report_path"] = str(markdown_path)
    scan["pdf_report_path"] = str(pdf_path)
    insert_scan(scan)
    return scan


@app.get("/", response_class=HTMLResponse)
def home() -> HTMLResponse:
    """Serve the dashboard."""
    return HTMLResponse((STATIC_DIR / "index.html").read_text(encoding="utf-8"))


@app.post("/scan")
def create_scan(request: ScanRequest) -> dict[str, Any]:
    """Run a safe, non-invasive audit for an authorized target."""
    try:
        target = normalize_target(request.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return run_scan(target, request.scan_type)


@app.get("/scans")
def recent_scans() -> list[dict[str, Any]]:
    """Return recent scan history."""
    return list_scans()


@app.get("/scans/{scan_id}")
def scan_detail(scan_id: str) -> dict[str, Any]:
    """Return one scan record."""
    scan = get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    scan.update(build_risk_result(scan["findings"]))
    return scan


def _report_response(scan_id: str, key: str, media_type: str) -> FileResponse:
    scan = get_scan(scan_id)
    if not scan or not scan.get(key):
        raise HTTPException(status_code=404, detail="Report not found")
    path = Path(scan[key])
    if not path.exists():
        raise HTTPException(status_code=404, detail="Report file is missing")
    return FileResponse(path, media_type=media_type, filename=path.name)


@app.get("/reports/{scan_id}/markdown")
def markdown_report(scan_id: str) -> FileResponse:
    """Download a Markdown report."""
    return _report_response(scan_id, "markdown_report_path", "text/markdown")


@app.get("/reports/{scan_id}/pdf")
def pdf_report(scan_id: str) -> FileResponse:
    """Download a PDF report."""
    return _report_response(scan_id, "pdf_report_path", "application/pdf")
