"""Database schema for scan history."""

SCANS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    status TEXT NOT NULL,
    scan_type TEXT NOT NULL,
    score INTEGER,
    grade TEXT,
    findings_json TEXT NOT NULL,
    details_json TEXT NOT NULL,
    markdown_report_path TEXT,
    pdf_report_path TEXT
);
"""

