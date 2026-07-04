"""Order API routes for the Flask vulnerability test fixture."""

from __future__ import annotations

from auth import require_auth
from flask import Blueprint, g, jsonify, request
from services.order_service import (
    fetch_order_by_id,
    list_orders_for_owner,
    search_orders_by_item,
)

orders_bp = Blueprint("orders", __name__, url_prefix="/api/orders")


@orders_bp.route("/mine", methods=["GET"])
@require_auth
def get_my_orders():
    """Return orders belonging to the authenticated caller."""
    owner_id = g.current_user["id"]
    return jsonify({"orders": list_orders_for_owner(owner_id)})


@orders_bp.route("/<int:order_id>", methods=["GET"])
@require_auth
def get_order_detail(order_id: int):
    """Fetch a single order by ID (deliberately missing ownership check)."""
    order = fetch_order_by_id(order_id)
    if order is None:
        return jsonify({"error": "order not found"}), 404
    return jsonify({"order": order})


@orders_bp.route("/search", methods=["GET"])
@require_auth
def search_orders():
    """Search orders by item keyword (deliberate SQLi via service layer)."""
    keyword = request.args.get("q", "")
    results = search_orders_by_item(keyword)
    return jsonify({"results": results})
