"""Vercel Python Serverless Function entrypoint for CTI Advisory Studio."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

# Vercel's filesystem is read-only except the system temp dir
os.environ.setdefault("CTI_APP_DATA_DIR", str(Path(tempfile.gettempdir()) / "cti_shared_data"))
os.environ.setdefault("CTI_ENV", "production")
os.environ.setdefault("CTI_SERVER_MODE", "1")
os.environ.setdefault("CTI_COOKIE_SECURE", "1")
os.environ.setdefault("CTI_REQUIRE_USER_SESSION", "1")
os.environ.setdefault("CTI_SECRETS_BACKEND", "db")

Path(os.environ["CTI_APP_DATA_DIR"]).mkdir(parents=True, exist_ok=True)

from server_main import build_app  # noqa: E402

app = build_app()
