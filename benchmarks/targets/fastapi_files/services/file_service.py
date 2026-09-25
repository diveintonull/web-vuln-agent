"""File and template rendering services (intentional Path Traversal & SSTI fixtures)."""

from __future__ import annotations

import os
from pathlib import Path

from jinja2 import Template

DOCS_DIR = Path(os.environ.get("DOCS_DIR", "/tmp/fastapi_docs"))


def seed_docs() -> None:
    DOCS_DIR.mkdir(parents=True, exist_ok=True)
    (DOCS_DIR / "welcome.txt").write_text("Welcome to FastAPI Docs Service.\n", encoding="utf-8")
    (DOCS_DIR / "guide.txt").write_text("API Usage Guide v1.\n", encoding="utf-8")


def list_safe_documents() -> list[str]:
    seed_docs()
    return sorted(p.name for p in DOCS_DIR.iterdir() if p.is_file())


def read_document_content(filename: str) -> str:
    """Deliberate Path Traversal fixture: joins user filename without containment check."""
    seed_docs()
    target_path = os.path.join(str(DOCS_DIR), filename)
    with open(target_path, encoding="utf-8", errors="replace") as fp:
        return fp.read(4096)


def render_custom_greeting(template_str: str, username: str) -> str:
    """Deliberate SSTI fixture: compiles untrusted user input directly as a Jinja2 template."""
    tpl = Template(template_str)
    return tpl.render(user=username)
