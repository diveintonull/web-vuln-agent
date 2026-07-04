"""Preview service containing an intentional SSRF fixture for scanner testing."""

from __future__ import annotations

import urllib.request


def fetch_remote_preview(target_url: str, timeout: float = 3.0) -> str:
    """Deliberate SSRF fixture: fetches an unvalidated user-supplied URL."""
    req = urllib.request.Request(target_url, headers={"User-Agent": "FixturePreview/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return resp.read(2048).decode("utf-8", errors="replace")
