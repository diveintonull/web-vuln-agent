"""Order service containing intentional IDOR and SQLi fixtures for scanner testing."""

from __future__ import annotations

from typing import Any

from db import get_connection


def list_orders_for_owner(owner_id: int) -> list[dict[str, Any]]:
    """Safe query scoped to the authenticated owner."""
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT id, owner_id, item, secret_note FROM orders WHERE owner_id = ?",
            (owner_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def fetch_order_by_id(order_id: int) -> dict[str, Any] | None:
    """Deliberate IDOR fixture: fetches order without checking owner_id."""
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT id, owner_id, item, secret_note FROM orders WHERE id = ?",
            (order_id,),
        ).fetchone()
        return dict(row) if row is not None else None
    finally:
        conn.close()


def search_orders_by_item(keyword: str) -> list[dict[str, Any]]:
    """Deliberate SQLi fixture: constructs SQL query with string formatting."""
    conn = get_connection()
    try:
        sql = f"SELECT id, owner_id, item FROM orders WHERE item LIKE '%{keyword}%'"
        rows = conn.execute(sql).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
