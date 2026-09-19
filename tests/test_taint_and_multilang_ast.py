"""Tests for AST taint analysis, parameterized sink filtering, and pure-AST Go/JS slicing."""

from __future__ import annotations

from pathlib import Path

from web_vuln_agent.analysis import CallGraphSlicer, RepositoryIndex
from web_vuln_agent.models import VulnType


def test_python_taint_eliminates_false_sqli_on_parameterized_queries(
    vuln_flask_app_path: Path,
) -> None:
    index = RepositoryIndex(vuln_flask_app_path).build()
    slicer = CallGraphSlicer(index)
    targets = {t.route.path: t for t in slicer.build_candidate_targets()}

    # Safe parameterized route should have ZERO suspected vulnerabilities
    mine = targets["/api/orders/mine"]
    assert mine.suspected_vuln_types == []
    assert mine.risk_score == 0.0

    # IDOR route uses parameterized SQL: should suspect IDOR only, NOT SQLi
    detail = targets["/api/orders/<int:order_id>"]
    assert VulnType.IDOR in detail.suspected_vuln_types
    assert VulnType.SQLI not in detail.suspected_vuln_types

    # Search route uses f-string SQL with request.args: MUST emit tainted SQLi flow
    search_route = next(r for r in index.routes if r.path == "/api/orders/search")
    search_slice = slicer.slice_route(search_route)
    assert any(f.sink_category == "sql" for f in search_slice.taint_flows)
    assert "Static Taint Flow Hints" in search_slice.code_bundle
    assert VulnType.SQLI in targets["/api/orders/search"].suspected_vuln_types

    # Preview route passes JSON body url to urlopen: MUST emit tainted SSRF flow
    preview_route = next(r for r in index.routes if r.path == "/api/preview/fetch")
    preview_slice = slicer.slice_route(preview_route)
    assert any(f.sink_category == "http" for f in preview_slice.taint_flows)
    assert VulnType.SSRF in targets["/api/preview/fetch"].suspected_vuln_types


def test_subprocess_list_vs_shell_true_taint(tmp_path: Path) -> None:
    (tmp_path / "diag.py").write_text(
        """
import subprocess
from flask import Flask, request

app = Flask(__name__)

@app.route("/safe-ping")
def safe_ping():
    host = request.args.get("host", "127.0.0.1")
    return subprocess.run(["ping", "-c", "1", host], shell=False).stdout

@app.route("/unsafe-ping")
def unsafe_ping():
    host = request.args.get("host", "127.0.0.1")
    return subprocess.run(f"ping -c 1 {host}", shell=True).stdout
""",
        encoding="utf-8",
    )

    index = RepositoryIndex(tmp_path).build()
    slicer = CallGraphSlicer(index)
    by_path = {t.route.path: t for t in slicer.build_candidate_targets()}

    assert VulnType.CMD_INJECTION not in by_path["/safe-ping"].suspected_vuln_types
    assert VulnType.CMD_INJECTION in by_path["/unsafe-ping"].suspected_vuln_types


def test_pure_ast_go_cross_file_callgraph_ignores_comments(tmp_path: Path) -> None:
    (tmp_path / "services").mkdir()
    (tmp_path / "handlers").mkdir()

    (tmp_path / "services" / "order_service.go").write_text(
        """
package services

import "database/sql"

func FetchOrder(db *sql.DB, id string) {
    db.Query("SELECT * FROM orders WHERE id = " + id)
}
""",
        encoding="utf-8",
    )
    (tmp_path / "handlers" / "orders.go").write_text(
        """
package handlers

import (
    "github.com/gin-gonic/gin"
    "demoapp/services"
)

func GetOrderHandler(c *gin.Context) {
    services.FetchOrder(nil, c.Param("order_id"))
}
""",
        encoding="utf-8",
    )
    (tmp_path / "main.go").write_text(
        """
package main

import (
    "github.com/gin-gonic/gin"
    "demoapp/handlers"
)

func main() {
    r := gin.Default()
    v1 := r.Group("/api/v1")
    // v1.GET("/commented-out", FakeHandler)
    v1.GET("/orders/:order_id", handlers.GetOrderHandler)
}
""",
        encoding="utf-8",
    )

    index = RepositoryIndex(tmp_path).build()
    slicer = CallGraphSlicer(index)
    route_paths = [r.path for r in index.routes]
    assert route_paths == ["/api/v1/orders/:order_id"]

    sliced = slicer.slice_route(index.routes[0], max_depth=3)
    assert "handlers/orders.go::GetOrderHandler" in sliced.chain
    assert "services/order_service.go::FetchOrder" in sliced.chain
    assert any(s.category == "sql" for s in sliced.sinks)


def test_pure_ast_js_cross_file_callgraph_ignores_comments(tmp_path: Path) -> None:
    (tmp_path / "routes").mkdir()
    (tmp_path / "services").mkdir()

    (tmp_path / "services" / "fetcher.js").write_text(
        """
const axios = require("axios");

async function fetchRemoteUrl(url) {
    const res = await axios.get(url);
    return res.data;
}

module.exports = { fetchRemoteUrl };
""",
        encoding="utf-8",
    )
    (tmp_path / "routes" / "preview.js").write_text(
        """
const express = require("express");
const { fetchRemoteUrl } = require("../services/fetcher");
const router = express.Router();

async function handlePreview(req, res) {
    const data = await fetchRemoteUrl(req.body.url);
    res.send(data);
}

// router.post("/commented-route", handlePreview);
router.post("/preview", handlePreview);
""",
        encoding="utf-8",
    )

    index = RepositoryIndex(tmp_path).build()
    slicer = CallGraphSlicer(index)
    assert [r.path for r in index.routes] == ["/preview"]

    sliced = slicer.slice_route(index.routes[0], max_depth=3)
    assert "routes/preview.js::handlePreview" in sliced.chain
    assert "services/fetcher.js::fetchRemoteUrl" in sliced.chain
    assert any(s.category == "http" for s in sliced.sinks)
