"""SQLite operations for WebTrust scan history."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from webtrust_snapshot.config import DATABASE_PATH
from webtrust_snapshot.database.models import SCANS_TABLE_SQL


def get_connection(db_path: Path = DATABASE_PATH) -> sqlite3.Connection:
    """Open a SQLite connection with row dictionaries enabled."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    return connection


def init_db() -> None:
    """Create database tables if they do not already exist."""
    with get_connection() as connection:
        connection.execute(SCANS_TABLE_SQL)
        connection.commit()


def insert_scan(scan: dict[str, Any]) -> None:
    """Insert a completed scan record."""
    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO scans (
                scan_id, target, timestamp, status, scan_type, score, grade,
                findings_json, details_json, markdown_report_path, pdf_report_path
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan["scan_id"],
                scan["target"],
                scan["timestamp"],
                scan["status"],
                scan["scan_type"],
                scan.get("score"),
                scan.get("grade"),
                json.dumps(scan.get("findings", [])),
                json.dumps(scan.get("details", {})),
                scan.get("markdown_report_path"),
                scan.get("pdf_report_path"),
            ),
        )
        connection.commit()


def _row_to_scan(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "scan_id": row["scan_id"],
        "target": row["target"],
        "timestamp": row["timestamp"],
        "status": row["status"],
        "scan_type": row["scan_type"],
        "score": row["score"],
        "grade": row["grade"],
        "findings": json.loads(row["findings_json"] or "[]"),
        "details": json.loads(row["details_json"] or "{}"),
        "markdown_report_path": row["markdown_report_path"],
        "pdf_report_path": row["pdf_report_path"],
    }


def list_scans(limit: int = 25) -> list[dict[str, Any]]:
    """Return recent scans ordered newest first."""
    with get_connection() as connection:
        rows = connection.execute(
            "SELECT * FROM scans ORDER BY timestamp DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [_row_to_scan(row) for row in rows]


def get_scan(scan_id: str) -> dict[str, Any] | None:
    """Return a scan by id, or None when it does not exist."""
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
    return _row_to_scan(row) if row else None

