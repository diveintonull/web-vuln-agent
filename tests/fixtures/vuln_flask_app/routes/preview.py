"""Preview API routes for the Flask vulnerability test fixture."""

from __future__ import annotations

from auth import require_auth
from flask import Blueprint, jsonify, request
from services.webhook_service import fetch_remote_preview

preview_bp = Blueprint("preview", __name__, url_prefix="/api/preview")


@preview_bp.route("/fetch", methods=["POST"])
@require_auth
def fetch_preview():
    """Fetch preview snippet for a user-provided URL (deliberate SSRF)."""
    body = request.get_json(silent=True) or {}
    target_url = str(body.get("url", ""))
    if not target_url:
        return jsonify({"error": "url is required"}), 400
    try:
        snippet = fetch_remote_preview(target_url)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 502
    return jsonify({"url": target_url, "snippet": snippet})
