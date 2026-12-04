"""Tests for cross-file callgraph slicing, sink detection, and token budgeting."""

from __future__ import annotations

from pathlib import Path

from web_vuln_agent.analysis.callgraph import CallGraphSlicer, RepositoryIndex
from web_vuln_agent.models import VulnType


def test_slice_flask_fixture_idor_sqli_ssrf(vuln_flask_app_path: Path) -> None:
    index = RepositoryIndex(vuln_flask_app_path).build()
    slicer = CallGraphSlicer(index)

    route_paths = {(r.method, r.path) for r in index.routes}
    assert route_paths == {
        ("GET", "/health"),
        ("GET", "/api/orders/mine"),
        ("GET", "/api/orders/<int:order_id>"),
        ("GET", "/api/orders/search"),
        ("POST", "/api/preview/fetch"),
    }

    # Check IDOR route slice crosses routes -> services -> db and pulls @require_auth
    idor_route = next(r for r in index.routes if r.path == "/api/orders/<int:order_id>")
    idor_slice = slicer.slice_route(idor_route, max_depth=3)
    assert "routes/orders.py::get_order_detail" in idor_slice.chain
    assert "services/order_service.py::fetch_order_by_id" in idor_slice.chain
    assert "db.py::get_connection" in idor_slice.chain
    assert "auth.py::require_auth" in idor_slice.chain
    assert idor_slice.has_auth is True
    assert any(s.category == "sql" for s in idor_slice.sinks)
    # Unrelated handlers in routes/orders.py should be folded
    assert "# (folded) def search_orders():" in idor_slice.code_bundle

    # Check SSRF route slice detects HTTP sink
    ssrf_route = next(r for r in index.routes if r.path == "/api/preview/fetch")
    ssrf_slice = slicer.slice_route(ssrf_route, max_depth=3)
    assert "services/webhook_service.py::fetch_remote_preview" in ssrf_slice.chain
    assert any(s.category == "http" for s in ssrf_slice.sinks)

    # Candidate targets should rank vulnerable endpoints ahead of /health
    candidates = slicer.build_candidate_targets()
    assert candidates[-1].route.path == "/health"
    idor_cand = next(c for c in candidates if c.route.path == "/api/orders/<int:order_id>")
    assert VulnType.IDOR in idor_cand.suspected_vuln_types
    ssrf_cand = next(c for c in candidates if c.route.path == "/api/preview/fetch")
    assert VulnType.SSRF in ssrf_cand.suspected_vuln_types


def test_relative_import_and_self_method_resolution(tmp_path: Path) -> None:
    pkg = tmp_path / "pkg"
    (pkg / "routes").mkdir(parents=True)
    (pkg / "services").mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "routes" / "__init__.py").write_text("")
    (pkg / "services" / "__init__.py").write_text("")

    (pkg / "services" / "runner.py").write_text(
        """
import subprocess

class CommandService:
    def run(self, host: str) -> str:
        return self._exec(host)

    def _exec(self, host: str) -> str:
        return subprocess.check_output(["ping", "-c", "1", host]).decode()
"""
    )
    (pkg / "routes" / "diag.py").write_text(
        """
from fastapi import APIRouter
from ..services.runner import CommandService

router = APIRouter(prefix="/diag")

@router.get("/ping")
def ping(host: str):
    svc = CommandService()
    return svc.run(host)
"""
    )

    index = RepositoryIndex(tmp_path).build()
    slicer = CallGraphSlicer(index)
    assert len(index.routes) == 1
    route = index.routes[0]
    assert route.path == "/diag/ping"

    sliced = slicer.slice_route(route, max_depth=4)
    assert "pkg/services/runner.py::CommandService.run" in sliced.chain
    assert "pkg/services/runner.py::CommandService._exec" in sliced.chain
    assert any(s.category == "exec" for s in sliced.sinks)


def test_slice_token_budget_truncation(vuln_flask_app_path: Path) -> None:
    index = RepositoryIndex(vuln_flask_app_path).build()
    slicer = CallGraphSlicer(index)
    route = next(r for r in index.routes if r.path == "/api/orders/<int:order_id>")

    tight_slice = slicer.slice_route(route, max_depth=3, max_tokens=150)
    assert "truncated due to token budget" in tight_slice.code_bundle


def test_fastapi_depends_auth_included_in_slice(tmp_path: Path) -> None:
    (tmp_path / "auth.py").write_text(
        """
def get_current_user(token: str = ""):
    return {"id": 1, "role": "user"}
""",
        encoding="utf-8",
    )
    (tmp_path / "api.py").write_text(
        """
from fastapi import APIRouter, Depends
from auth import get_current_user

router = APIRouter(prefix="/v1")

@router.get("/records/{record_id}")
async def read_record(record_id: int, user=Depends(get_current_user)):
    return {"id": record_id, "caller": user["id"]}
""",
        encoding="utf-8",
    )

    index = RepositoryIndex(tmp_path).build()
    slicer = CallGraphSlicer(index)
    assert len(index.routes) == 1
    route = index.routes[0]
    assert route.path == "/v1/records/{record_id}"
    assert "Depends(get_current_user)" in route.auth_decorators

    sliced = slicer.slice_route(route)
    assert sliced.has_auth is True
    assert "auth.py::get_current_user" in sliced.chain


def test_slice_includes_module_globals_startup_hook_and_new_sinks(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        """
import urllib.request
from fastapi import FastAPI
from lxml import etree

SECRET_KEY = "hardcoded-dev-secret"
USERS = {"admin": "superpass"}
app = FastAPI()

@app.on_event("startup")
async def startup_event():
    USERS["seed"] = "seeded"

@app.post("/fetch")
async def fetch_avatar(url: str):
    urllib.request.urlretrieve(url, "/tmp/img.png")
    return {"ok": True}

@app.post("/xml")
async def parse_xml(payload: str):
    return str(etree.fromstring(payload.encode()))
""",
        encoding="utf-8",
    )

    index = RepositoryIndex(tmp_path).build()
    slicer = CallGraphSlicer(index)
    fetch_route = next(r for r in index.routes if r.path == "/fetch")
    fetch_slice = slicer.slice_route(fetch_route)
    assert 'SECRET_KEY = "hardcoded-dev-secret"' in fetch_slice.code_bundle
    assert "async def startup_event():" in fetch_slice.code_bundle
    assert any(s.category == "http" for s in fetch_slice.sinks)

    xml_route = next(r for r in index.routes if r.path == "/xml")
    xml_slice = slicer.slice_route(xml_route)
    assert any(s.category == "file" for s in xml_slice.sinks)
