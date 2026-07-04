"""Flask entry point for the minimal vulnerable target fixture."""

from __future__ import annotations

import os

from db import init_db
from flask import Flask, jsonify
from routes.orders import orders_bp
from routes.preview import preview_bp


def create_app() -> Flask:
    app = Flask(__name__)
    init_db()
    app.register_blueprint(orders_bp)
    app.register_blueprint(preview_bp)

    @app.route("/health", methods=["GET"])
    def health():
        return jsonify({"status": "ok"})

    return app


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    create_app().run(host="0.0.0.0", port=port, debug=False)
