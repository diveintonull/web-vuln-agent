"""Tests for Go/JS Tree-sitter support, PR diff impact, GitHub PR reviews, and mcp-guard."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from web_vuln_agent.analysis import (
    CallGraphSlicer,
    DiffImpactAnalyzer,
    RepositoryIndex,
    parse_unified_diff,
)
from web_vuln_agent.llm import ExecutionTracer, load_trace
from web_vuln_agent.mcp_servers import MCPGuardClient, MCPGuardConfig, MCPGuardDeniedError
from web_vuln_agent.models import (
    ConfirmedVuln,
    OracleResult,
    PatchResult,
    TaskState,
    VulnHypothesis,
    VulnType,
)
from web_vuln_agent.reporting import build_pr_review_payload


def test_go_gin_and_express_js_route_and_sink_extraction(tmp_path: Path) -> None:
    (tmp_path / "server.go").write_text(
        """
package main

import (
    "os/exec"
    "github.com/gin-gonic/gin"
)

func GetOrder(c *gin.Context) {
    id := c.Param("order_id")
    db.Query("SELECT * FROM orders WHERE id = " + id)
}

func RunPing(c *gin.Context) {
    exec.Command("ping", "-c", "1", c.Query("host"))
}

func main() {
    r := gin.Default()
    v1 := r.Group("/api/v1")
    v1.GET("/orders/:order_id", AuthMiddleware, GetOrder)
    v1.POST("/ping", RunPing)
}
""",
        encoding="utf-8",
    )

    (tmp_path / "app.js").write_text(
        """
const express = require("express");
const axios = require("axios");
const app = express();

async function fetchPreview(req, res) {
    const resp = await axios.get(req.body.url);
    res.send(resp.data);
}

app.post("/api/js/preview", authMiddleware, fetchPreview);
""",
        encoding="utf-8",
    )

    index = RepositoryIndex(tmp_path).build()
    slicer = CallGraphSlicer(index)
    targets = slicer.build_candidate_targets()

    by_path = {(t.route.language, t.route.path): t for t in targets}
    assert ("go", "/api/v1/orders/:order_id") in by_path
    assert ("go", "/api/v1/ping") in by_path
    assert ("javascript", "/api/js/preview") in by_path

    go_order = by_path[("go", "/api/v1/orders/:order_id")]
    assert go_order.has_auth is True
    assert VulnType.IDOR in go_order.suspected_vuln_types
    assert VulnType.SQLI in go_order.suspected_vuln_types

    go_ping = by_path[("go", "/api/v1/ping")]
    assert VulnType.CMD_INJECTION in go_ping.suspected_vuln_types

    js_preview = by_path[("javascript", "/api/js/preview")]
    assert js_preview.has_auth is True
    assert VulnType.SSRF in js_preview.suspected_vuln_types


def test_pr_diff_impact_isolates_only_affected_route(vuln_flask_app_path: Path) -> None:
    index = RepositoryIndex(vuln_flask_app_path).build()
    analyzer = DiffImpactAnalyzer(index)

    # Simulate a PR modifying ONLY `fetch_order_by_id` inside services/order_service.py
    sample_diff = """diff --git a/services/order_service.py b/services/order_service.py
--- a/services/order_service.py
+++ b/services/order_service.py
@@ -24,1 +24,2 @@ def fetch_order_by_id(order_id: int):
+    # modified order lookup query
     row = conn.execute(
"""
    changes = parse_unified_diff(sample_diff)
    assert len(changes) == 1
    assert 24 in changes[0].changed_lines

    impacted = analyzer.find_impacted_targets(sample_diff)
    impacted_paths = [t.route.path for t in impacted]
    assert impacted_paths == ["/api/orders/<int:order_id>"]


def test_github_pr_review_payload_generation() -> None:
    clean_state = TaskState(run_id="pr-clean", repo_path="/tmp/repo", mode="pr")
    clean_payload = build_pr_review_payload(clean_state)
    assert clean_payload["event"] == "COMMENT"
    assert clean_payload["comments"] == []

    vuln = ConfirmedVuln(
        vuln_id="vuln-1234",
        hypothesis=VulnHypothesis(
            hypothesis_id="h1",
            target_id="t1",
            vuln_type=VulnType.IDOR,
            title="Missing owner check",
            summary="Allows reading other user's order.",
            file_path="routes/orders.py",
            line=25,
            trigger_path="GET /api/orders/102",
        ),
        oracle=OracleResult(
            confirmed=True,
            oracle_type="idor",
            evidence="Victim canary leaked under HTTP 200.",
        ),
        patch=PatchResult(
            applied=True,
            diff="--- a/routes/orders.py\n+++ b/routes/orders.py\n@@ -1 +1 @@\n-old\n+new\n",
            poc_blocked=True,
            tests_passed=True,
        ),
    )
    dirty_state = TaskState(
        run_id="pr-dirty",
        repo_path="/tmp/repo",
        mode="pr",
        confirmed_vulns=[vuln],
    )
    payload = build_pr_review_payload(dirty_state)
    assert payload["event"] == "REQUEST_CHANGES"
    assert len(payload["comments"]) == 1
    assert payload["comments"][0]["path"] == "routes/orders.py"
    assert "```diff" in payload["comments"][0]["body"]


async def test_mcp_guard_proxy_allow_and_deny(tmp_path: Path) -> None:
    async def handle_guard(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        raw = await reader.read(8192)
        body_part = raw.decode("utf-8", errors="replace").split("\r\n\r\n", 1)[-1]
        req = json.loads(body_part)
        if req["tool"] == "apply_patch" and ".." in str(req["arguments"]):
            resp_obj = {"decision": "deny", "reason": "path traversal blocked by policy"}
        else:
            resp_obj = {"decision": "allow", "reason": "policy ok"}
        body = json.dumps(resp_obj)
        resp = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
            f"{body}"
        )
        writer.write(resp.encode("utf-8"))
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handle_guard, "127.0.0.1", 0)
    port = int(server.sockets[0].getsockname()[1])
    trace_path = tmp_path / "guard_trace.jsonl"
    try:
        tracer = ExecutionTracer(run_id="run-guard", trace_path=trace_path)
        guard = MCPGuardClient(
            config=MCPGuardConfig(proxy_url=f"http://127.0.0.1:{port}"),
            tracer=tracer,
        )

        # Allowed call delegates cleanly
        res = await guard.invoke(
            actor="static_audit",
            server_name="code_server",
            tool_name="list_routes",
            arguments={"limit": 5},
            local_handler=lambda limit: {"count": limit},
        )
        assert res == {"count": 5}

        # Denied call raises MCPGuardDeniedError and logs to trace
        with pytest.raises(MCPGuardDeniedError, match="path traversal blocked"):
            await guard.invoke(
                actor="patch_agent",
                server_name="patch_server",
                tool_name="apply_patch",
                arguments={"file_path": "../../etc/passwd"},
                local_handler=lambda file_path: {"applied": True},
            )

        events = load_trace(trace_path)
        assert any(e.metadata.get("guard_decision") == "allow" for e in events)
        assert any(e.metadata.get("guard_decision") == "deny" for e in events)
    finally:
        server.close()
        await server.wait_closed()
