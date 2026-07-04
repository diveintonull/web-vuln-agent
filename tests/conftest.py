"""Shared pytest fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).parent / "fixtures"
VULN_FLASK_APP_DIR = FIXTURES_DIR / "vuln_flask_app"


@pytest.fixture
def vuln_flask_app_path() -> Path:
    """Path to the minimal vulnerable Flask test application."""
    assert VULN_FLASK_APP_DIR.is_dir()
    return VULN_FLASK_APP_DIR
