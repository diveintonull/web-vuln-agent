"""Minimal token authentication helper for the Flask test fixture."""

from __future__ import annotations

from collections.abc import Callable
from functools import wraps
from typing import Any

from db import get_connection
from flask import g, jsonify, request


def require_auth(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Authenticate caller via X-Auth-Token header."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        token = request.headers.get("X-Auth-Token", "")
        if not token:
            return jsonify({"error": "missing auth token"}), 401
        conn = get_connection()
        try:
            row = conn.execute(
                "SELECT id, username, role FROM users WHERE api_token = ?", (token,)
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            return jsonify({"error": "invalid auth token"}), 401
        g.current_user = dict(row)
        return fn(*args, **kwargs)

    return wrapper
