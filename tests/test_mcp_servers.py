"""Integration tests for code_server, sandbox_server, and patch_server MCP tools."""

from __future__ import annotations

import asyncio
import shutil
from pathlib import Path

from web_vuln_agent.mcp_servers import (
    CodeToolService,
    PatchToolService,
    SandboxToolService,
    create_code_mcp_server,
    create_patch_mcp_server,
    create_sandbox_mcp_server,
)


async def _start_mock_target_server(
    patched_flag: dict[str, bool],
) -> tuple[asyncio.Server, str]:
    """Start a lightweight local HTTP server simulating login cookies, redirect, and IDOR."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        raw = await reader.read(4096)
        text = raw.decode("utf-8", errors="replace")
        lines = text.split("\r\n")
        req_line = lines[0] if lines else "GET / HTTP/1.1"
        parts = req_line.split(" ")
        path = parts[1] if len(parts) >= 2 else "/"
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if not line:
                break
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        cookie = headers.get("cookie", "")
        if path == "/login":
            resp = (
                "HTTP/1.1 302 Found\r\n"
                "Set-Cookie: sid=alice-session; Path=/\r\n"
                "Location: /me\r\n"
                "Content-Length: 0\r\n"
                "Connection: close\r\n\r\n"
            )
        elif path == "/me":
            body = '{"user": "alice"}' if "sid=alice-session" in cookie else '{"error": "unauth"}'
            status = "200 OK" if "sid=alice-session" in cookie else "401 Unauthorized"
            resp = (
                f"HTTP/1.1 {status}\r\n"
                "Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n\r\n"
                f"{body}"
            )
        elif path == "/api/orders/102":
            if "sid=alice-session" not in cookie:
                status, body = "401 Unauthorized", '{"error": "unauth"}'
            elif patched_flag["idor_fixed"]:
                status, body = "403 Forbidden", '{"error": "forbidden"}'
            else:
                status = "200 OK"
                body = '{"order": {"id": 102, "secret_note": "CANARY_BOB_ORDER_SECRET_102"}}'
            resp = (
                f"HTTP/1.1 {status}\r\n"
                "Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n\r\n"
                f"{body}"
            )
        elif path == "/health":
            body = '{"status": "ok"}'
            resp = (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n\r\n"
                f"{body}"
            )
        else:
            body = '{"error": "not found"}'
            resp = (
                "HTTP/1.1 404 Not Found\r\n"
                "Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n\r\n"
                f"{body}"
            )

        writer.write(resp.encode("utf-8"))
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = int(server.sockets[0].getsockname()[1])
    return server, f"http://127.0.0.1:{port}"


async def test_code_mcp_server_tools(vuln_flask_app_path: Path) -> None:
    mcp_srv = create_code_mcp_server(vuln_flask_app_path)
    tools = await mcp_srv.list_tools()
    tool_names = {t.name for t in tools}
    assert {"list_routes", "get_slice", "read_symbol"} <= tool_names

    svc = CodeToolService(vuln_flask_app_path)
    routes = svc.list_routes()
    assert len(routes) == 5
    assert routes[-1]["path"] == "/health"

    sliced = svc.get_slice("/api/orders/<int:order_id>", method="GET")
    assert "services/order_service.py::fetch_order_by_id" in sliced["chain"]

    sym = svc.read_symbol("fetch_remote_preview")
    assert len(sym["matches"]) == 1
    assert "urlopen" in sym["matches"][0]["source"]


async def test_sandbox_mcp_cookie_session_redirect_and_oracle() -> None:
    patched = {"idor_fixed": False}
    server, base_url = await _start_mock_target_server(patched)
    try:
        svc = SandboxToolService(base_url_override=base_url)
        mcp_srv = create_sandbox_mcp_server(svc)
        tools = await mcp_srv.list_tools()
        assert {"start_app", "stop_app", "http_probe", "check_oracle"} <= {t.name for t in tools}

        # Step 1: Login sets cookie and follows redirect /login -> /me
        login_resp = await svc.http_probe(
            "POST",
            "/login",
            follow_redirects=True,
            session_name="alice",
        )
        assert login_resp["status_code"] == 200
        assert login_resp["cookies"]["sid"] == "alice-session"
        assert len(login_resp["redirect_chain"]) == 1
        assert login_resp["redirect_chain"][0]["status_code"] == 302

        # Step 2: Authenticated cookie carries over automatically for session 'alice'
        order_resp = await svc.http_probe("GET", "/api/orders/102", session_name="alice")
        assert order_resp["status_code"] == 200
        assert order_resp["probe_id"].startswith("probe-")
        svc.set_oracle_context({"victim_canary": "CANARY_BOB_ORDER_SECRET_102"})
        oracle_out = svc.check_oracle(
            vuln_type="idor",
            probe_id=order_resp["probe_id"],
        )
        assert oracle_out["confirmed"] is True

        # Separate unauthenticated session should not inherit alice's cookie
        anon_resp = await svc.http_probe("GET", "/api/orders/102", session_name="anon")
        assert anon_resp["status_code"] == 401
    finally:
        server.close()
        await server.wait_closed()


async def test_patch_mcp_server_apply_revert_and_rerun_poc(
    vuln_flask_app_path: Path,
    tmp_path: Path,
) -> None:
    repo_copy = tmp_path / "app"
    shutil.copytree(vuln_flask_app_path, repo_copy)

    patched = {"idor_fixed": False}
    server, base_url = await _start_mock_target_server(patched)
    try:
        sandbox_svc = SandboxToolService(base_url_override=base_url)
        patch_svc = PatchToolService(repo_copy, sandbox_service=sandbox_svc)
        mcp_srv = create_patch_mcp_server(repo_copy, sandbox_service=sandbox_svc)
        tools = await mcp_srv.list_tools()
        assert {"apply_patch", "revert_patch", "run_tests", "rerun_poc"} <= {
            t.name for t in tools
        }

        # Reject path traversal outside repo root
        bad_patch = patch_svc.apply_patch("../escape.py", "a", "b")
        assert bad_patch["applied"] is False
        assert "escapes repository root" in bad_patch["error"]

        # Apply minimal IDOR ownership fix to routes/orders.py
        old_code = (
            "    order = fetch_order_by_id(order_id)\n"
            "    if order is None:\n"
            "        return jsonify({\"error\": \"order not found\"}), 404\n"
            "    return jsonify({\"order\": order})"
        )
        new_code = (
            "    order = fetch_order_by_id(order_id)\n"
            "    if order is None:\n"
            "        return jsonify({\"error\": \"order not found\"}), 404\n"
            "    if order[\"owner_id\"] != g.current_user[\"id\"]:\n"
            "        return jsonify({\"error\": \"forbidden\"}), 403\n"
            "    return jsonify({\"order\": order})"
        )
        res = patch_svc.apply_patch("routes/orders.py", old_code, new_code)
        assert res["applied"] is True
        assert 'order["owner_id"] != g.current_user["id"]' in res["diff"]

        # Before server reload (unpatched): PoC is NOT blocked
        poc_steps = [
            {"method": "POST", "path": "/login", "session_name": "attacker"},
            {"method": "GET", "path": "/api/orders/102", "session_name": "attacker"},
        ]
        before = await patch_svc.rerun_poc(
            poc_requests=poc_steps,
            vuln_type="idor",
            oracle_kwargs={"victim_canary": "CANARY_BOB_ORDER_SECRET_102"},
        )
        assert before["poc_blocked"] is False

        # After server reload (patched): PoC IS blocked & smoke tests pass
        patched["idor_fixed"] = True
        after = await patch_svc.rerun_poc(
            poc_requests=poc_steps,
            vuln_type="idor",
            oracle_kwargs={"victim_canary": "CANARY_BOB_ORDER_SECRET_102"},
        )
        assert after["poc_blocked"] is True
        assert after["last_status_code"] == 403

        reg = await patch_svc.run_tests(
            smoke_requests=[{"method": "GET", "path": "/health", "expected_status": 200}]
        )
        assert reg["passed"] is True

        # Revert restores original file contents cleanly
        rev = patch_svc.revert_patch()
        assert rev["reverted"] is True
        assert "routes/orders.py" in rev["files"]
        assert "forbidden" not in (repo_copy / "routes" / "orders.py").read_text()
    finally:
        server.close()
        await server.wait_closed()
