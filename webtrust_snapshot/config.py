"""Application configuration for WebTrust Security Snapshot."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = BASE_DIR / "sample_reports"
STATIC_DIR = BASE_DIR / "static"

DATABASE_PATH = Path(os.getenv("WEBTRUST_DATABASE", DATA_DIR / "webtrust.sqlite3"))
REQUEST_TIMEOUT_SECONDS = float(os.getenv("WEBTRUST_REQUEST_TIMEOUT", "8"))
TLS_TIMEOUT_SECONDS = float(os.getenv("WEBTRUST_TLS_TIMEOUT", "8"))
NEAR_EXPIRY_DAYS = int(os.getenv("WEBTRUST_NEAR_EXPIRY_DAYS", "30"))

APP_NAME = "WebTrust Security Snapshot"
APP_VERSION = "1.0.0"

