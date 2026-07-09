"""Unit tests for Tree-sitter Python AST parsing and route extraction."""

from __future__ import annotations

from pathlib import Path

from web_vuln_agent.analysis.parser import PythonASTParser, extract_python_routes


def test_parse_functions_imports_and_calls() -> None:
    source = """
from services.order_service import fetch_order_by_id as load_order
from .db import get_connection

class OrderController:
    def show(self, order_id: int) -> dict:
        conn = get_connection()
        return load_order(order_id)
"""
    parser = PythonASTParser()
    parsed = parser.parse_source(source, "controllers/order.py")

    assert len(parsed.imports) == 2
    assert parsed.imports[0].module == "services.order_service"
    assert parsed.imports[0].names == {"load_order": "fetch_order_by_id"}
    assert parsed.imports[1].is_relative is True
    assert parsed.imports[1].level == 1
    assert parsed.imports[1].module == "db"

    assert len(parsed.functions) == 1
    fn = parsed.functions[0]
    assert fn.qualname == "OrderController.show"
    assert fn.parameters == ["self", "order_id"]
    callees = [c.callee for c in fn.calls]
    assert "get_connection" in callees
    assert "load_order" in callees


def test_extract_fastapi_routes() -> None:
    source = """
from fastapi import APIRouter

router = APIRouter()

@router.get("/items/{item_id}")
async def read_item(item_id: int):
    return {"id": item_id}

@router.post("/items")
async def create_item(payload: dict):
    return payload
"""
    parser = PythonASTParser()
    parsed = parser.parse_source(source, "routes/items.py")
    routes = extract_python_routes(parsed)

    assert len(routes) == 2
    assert {(r.method, r.path, r.handler_name) for r in routes} == {
        ("GET", "/items/{item_id}", "read_item"),
        ("POST", "/items", "create_item"),
    }


def test_extract_routes_from_flask_fixture(vuln_flask_app_path: Path) -> None:
    parser = PythonASTParser()
    app_parsed = parser.parse_file(vuln_flask_app_path / "app.py", relative_to=vuln_flask_app_path)
    routes = extract_python_routes(app_parsed)

    assert len(routes) == 1
    assert routes[0].method == "GET"
    assert routes[0].path == "/health"
    assert routes[0].handler_name == "health"


def test_resolve_flask_blueprint_and_fastapi_prefixes(vuln_flask_app_path: Path) -> None:
    parser = PythonASTParser()
    orders_parsed = parser.parse_file(
        vuln_flask_app_path / "routes" / "orders.py", relative_to=vuln_flask_app_path
    )
    orders_routes = extract_python_routes(orders_parsed)
    assert {(r.method, r.path, r.handler_name) for r in orders_routes} == {
        ("GET", "/api/orders/mine", "get_my_orders"),
        ("GET", "/api/orders/<int:order_id>", "get_order_detail"),
        ("GET", "/api/orders/search", "search_orders"),
    }
    assert all(r.auth_decorators == ["@require_auth"] for r in orders_routes)

    fastapi_src = """
from fastapi import APIRouter
users_router = APIRouter(prefix="/v2/users")

@users_router.get("/{user_id}")
async def get_user(user_id: int):
    return {"id": user_id}
"""
    parsed_fa = parser.parse_source(fastapi_src, "routes/users.py")
    fa_routes = extract_python_routes(parsed_fa)
    assert len(fa_routes) == 1
    assert fa_routes[0].path == "/v2/users/{user_id}"
