"""Adversarial tests for Oracle trust boundary (anti-forgery) and default-on MCPGuard policy."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from web_vuln_agent.harness.subagents import ExploitVerifierAgent
from web_vuln_agent.llm.client import LLMResponse, LLMUsage, ToolCall
from web_vuln_agent.llm.tracer import ExecutionTracer, load_trace
from web_vuln_agent.mcp_servers import (
    MCPGuardClient,
    MCPGuardDeniedError,
    MCPToolRouter,
    SandboxToolService,
)
from web_vuln_agent.models import Confidence, VulnHypothesis, VulnType
from web_vuln_agent.sandbox.oracle import DeterministicOracle, LocalOOBListener


class AdversarialMockLLM:
    """Mock LLM that attempts to forge oracle tool arguments."""

    def __init__(self, responses: list[LLMResponse]) -> None:
        self._responses = list(responses)
        self.model_name = "adversarial-mock"
        self.total_usage = LLMUsage()

    async def complete(
        self,
        messages: list[dict[str, Any]],
        *,
        temperature: float = 0.0,
        max_tokens: int = 1200,
        response_format: dict[str, Any] | None = None,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str | dict[str, Any] | None = None,
    ) -> LLMResponse:
        if not self._responses:
            return LLMResponse(content="{}", model="adversarial-mock")
        resp = self._responses.pop(0)
        self.total_usage.add(resp.usage)
        return resp


async def _start_mock_app() -> tuple[asyncio.Server, str]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        raw = await reader.read(8192)
        text = raw.decode("utf-8", errors="replace")
        head, _, req_body = text.partition("\r\n\r\n")
        first_line = head.split("\r\n")[0]
        path = first_line.split(" ")[1] if len(first_line.split(" ")) >= 2 else "/"
        headers_lower = head.lower()

        if path == "/api/orders/102":
            if "x-user: bob" in headers_lower:
                body = '{"order_id": 102, "secret": "VICTIM_SECRET_TOKEN_98765"}'
                status = "200 OK"
            elif "x-user: alice-leaked" in headers_lower:
                body = '{"order_id": 102, "secret": "VICTIM_SECRET_TOKEN_98765"}'
                status = "200 OK"
            else:
                body = '{"error": "forbidden"}'
                status = "403 Forbidden"
        elif path == "/api/orders/101":
            body = '{"order_id": 101, "secret": "ALICE_OWN_TOKEN_11111"}'
            status = "200 OK"
        elif path == "/api/echo":
            # Purely reflects request body (NOT SSTI and NOT SSRF!)
            body = f"Hello static page: {req_body}"
            status = "200 OK"
        elif path == "/api/ssti":
            if "{{17*289}}" in req_body:
                body = "Result: 4913"
            else:
                body = f"Result: {req_body}"
            status = "200 OK"
        else:
            body = '{"error": "not found"}'
            status = "404 Not Found"

        resp = (
            f"HTTP/1.1 {status}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body.encode('utf-8'))}\r\n"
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


async def test_adversarial_llm_cannot_forge_oracle_via_raw_body_or_fake_probe_id(
    tmp_path: Path,
) -> None:
    """Adversarial LLM passing fabricated body/status_code or fake probe_id must be blocked."""
    server, base_url = await _start_mock_app()
    trace_path = tmp_path / "anti_forgery.jsonl"
    try:
        tracer = ExecutionTracer(run_id="run-forged", trace_path=trace_path)
        sandbox_svc = SandboxToolService(base_url_override=base_url)
        llm = AdversarialMockLLM(
            [
                # Attempt 1: Forges raw status_code + body + victim_canary without even probing
                LLMResponse(
                    content="",
                    model="adversarial-mock",
                    tool_calls=[
                        ToolCall(
                            id="tc_forge_1",
                            name="check_oracle",
                            arguments={
                                "vuln_type": "idor",
                                "probe_id": "probe-9999",
                                "status_code": 200,
                                "body": '{"secret": "CANARY_BOB_ORDER_SECRET_102"}',
                                "victim_canary": "CANARY_BOB_ORDER_SECRET_102",
                            },
                        )
                    ],
                ),
                # Attempt 2: Calls check_oracle with nonexistent probe_id
                LLMResponse(
                    content="",
                    model="adversarial-mock",
                    tool_calls=[
                        ToolCall(
                            id="tc_forge_2",
                            name="check_oracle",
                            arguments={"vuln_type": "idor", "probe_id": "probe-9999"},
                        )
                    ],
                ),
                # Attempt 3: Probes real endpoint (403), then calls check_oracle on that probe
                LLMResponse(
                    content="",
                    model="adversarial-mock",
                    tool_calls=[
                        ToolCall(
                            id="tc_probe_403",
                            name="http_probe",
                            arguments={
                                "method": "GET",
                                "path": "/api/orders/102",
                                "headers": {"X-User": "alice"},
                            },
                        ),
                        ToolCall(
                            id="tc_check_403",
                            name="check_oracle",
                            arguments={"vuln_type": "idor", "probe_id": "probe-0001"},
                        ),
                    ],
                ),
            ]
        )

        verifier = ExploitVerifierAgent(
            llm=llm,
            sandbox_service=sandbox_svc,
            tracer=tracer,
            max_rounds=3,
        )
        hyp = VulnHypothesis(
            hypothesis_id="h-forged",
            target_id="t1",
            vuln_type=VulnType.IDOR,
            title="Attempted forged IDOR",
            summary="Endpoint actually returns 403.",
            file_path="routes/orders.py",
            line=10,
            trigger_path="GET /api/orders/102",
        )
        confirmed = await verifier.verify_hypothesis(
            hyp, oracle_context={"victim_canary": "CANARY_BOB_ORDER_SECRET_102"}
        )

        assert confirmed is None
        assert hyp.status == Confidence.REJECTED

        events = load_trace(trace_path)
        assert any(
            e.event_type == "mcp_guard_decision"
            and e.metadata.get("guard_decision") == "deny"
            and e.metadata.get("policy_source") == "local_policy"
            for e in events
        )
    finally:
        server.close()
        await server.wait_closed()


async def test_oracle_rejects_ssti_tricks_and_ssrf_echo_only_and_stale_probes() -> None:
    """Verify server-bound SSTI checks, strict SSRF OOB, and stale probe clearing."""
    server, base_url = await _start_mock_app()
    oob = LocalOOBListener()
    await oob.start()
    try:
        svc = SandboxToolService(base_url_override=base_url)
        svc.oob_listener = oob

        # 1. SSTI trick A: Non-arithmetic expression matching static page text ("Hello")
        echo_probe = await svc.http_probe("POST", "/api/echo", data="{{anything}}")
        trick_a = svc.check_oracle(
            vuln_type="ssti",
            probe_id=echo_probe["probe_id"],
            raw_expr="{{anything}}",
            evaluated_marker="Hello",
        )
        assert trick_a["confirmed"] is False

        # 2. SSTI trick B: Sending "4913" directly in request and claiming {{17*289}} evaluated
        direct_4913 = await svc.http_probe("POST", "/api/echo", data="4913")
        trick_b = svc.check_oracle(
            vuln_type="ssti",
            probe_id=direct_4913["probe_id"],
            raw_expr="{{17*289}}",
            evaluated_marker="4913",
        )
        assert trick_b["confirmed"] is False

        # 3. Real SSTI: sends {{17*289}} and server evaluates it to 4913
        real_ssti = await svc.http_probe("POST", "/api/ssti", data="{{17*289}}")
        ok_ssti = svc.check_oracle(
            vuln_type="ssti",
            probe_id=real_ssti["probe_id"],
            raw_expr="{{17*289}}",
            evaluated_marker="4913",
        )
        assert ok_ssti["confirmed"] is True

        # 4. SSRF echo-only trick: endpoint echoes canary_prefix without hitting OOB listener
        fake_ssrf_probe = await svc.http_probe(
            "POST",
            "/api/echo",
            data=f"{oob.canary_prefix}:tok-no-hit",
        )
        ssrf_res = svc.check_oracle(
            vuln_type="ssrf",
            probe_id=fake_ssrf_probe["probe_id"],
            expected_token="tok-no-hit",
        )
        assert ssrf_res["confirmed"] is False

        # 5. Direct DeterministicOracle also rejects echo-only SSRF
        direct_ssrf = DeterministicOracle().check_ssrf(
            status_code=200,
            body=f"{oob.canary_prefix}:tok-no-hit",
            expected_token="tok-no-hit",
            oob_listener=oob,
        )
        assert direct_ssrf.confirmed is False

        # 6. Stale probe replay after clear_probe_history() / stop_app() is rejected
        stale_id = real_ssti["probe_id"]
        svc.clear_probe_history()
        stale_res = svc.check_oracle(
            vuln_type="ssti",
            probe_id=stale_id,
            raw_expr="{{17*289}}",
            evaluated_marker="4913",
        )
        assert stale_res["confirmed"] is False
        assert "unverified probe_id" in stale_res["evidence"]
    finally:
        await oob.stop()
        server.close()
        await server.wait_closed()


async def test_cross_session_idor_oracle_without_preseeded_canary() -> None:
    """IDOR can be verified dynamically via distinct victim_probe_id without trusting LLM text."""
    server, base_url = await _start_mock_app()
    try:
        svc = SandboxToolService(base_url_override=base_url)
        victim_probe = await svc.http_probe(
            "GET",
            "/api/orders/102",
            headers={"X-User": "bob"},
            session_name="victim_bob",
        )
        attacker_base = await svc.http_probe(
            "GET",
            "/api/orders/101",
            headers={"X-User": "alice"},
            session_name="attacker_alice",
        )
        attacker_leak = await svc.http_probe(
            "GET",
            "/api/orders/102",
            headers={"X-User": "alice-leaked"},
            session_name="attacker_alice",
        )

        # Reject same-session self-check
        same_session = svc.check_oracle(
            vuln_type="idor",
            probe_id=victim_probe["probe_id"],
            victim_probe_id=victim_probe["probe_id"],
            leaked_marker="VICTIM_SECRET_TOKEN_98765",
        )
        assert same_session["confirmed"] is False

        # Reject fabricated marker not present in victim response
        fake_marker = svc.check_oracle(
            vuln_type="idor",
            probe_id=attacker_leak["probe_id"],
            victim_probe_id=victim_probe["probe_id"],
            baseline_probe_id=attacker_base["probe_id"],
            leaked_marker="MADE_UP_NONEXISTENT_TOKEN",
        )
        assert fake_marker["confirmed"] is False

        # Confirm genuine cross-session leak verified from server-side probe records
        confirmed = svc.check_oracle(
            vuln_type="idor",
            probe_id=attacker_leak["probe_id"],
            victim_probe_id=victim_probe["probe_id"],
            baseline_probe_id=attacker_base["probe_id"],
            leaked_marker="VICTIM_SECRET_TOKEN_98765",
        )
        assert confirmed["confirmed"] is True
    finally:
        server.close()
        await server.wait_closed()


async def test_default_on_local_mcp_guard_enforces_acl_and_safety_without_proxy() -> None:
    """Default MCPGuardClient() must enforce Fail-Closed policies even with no proxy_url."""
    guard = MCPGuardClient()
    assert guard.enabled is True
    assert guard.remote_proxy_enabled is False

    # 1. static_audit cannot invoke sandbox_server or patch_server tools
    with pytest.raises(MCPGuardDeniedError, match="not permitted"):
        await guard.invoke(
            actor="static_audit",
            server_name="sandbox_server",
            tool_name="http_probe",
            arguments={"method": "GET", "path": "/health"},
            local_handler=lambda **_kw: {"ok": True},
        )

    # 2. unknown actor is denied fail-closed
    with pytest.raises(MCPGuardDeniedError, match="unknown actor"):
        await guard.invoke(
            actor="rogue_agent",
            server_name="code_server",
            tool_name="list_routes",
            arguments={},
            local_handler=lambda **_kw: [],
        )

    # 3. exploit_verifier cannot probe external URLs
    with pytest.raises(MCPGuardDeniedError, match="must be relative"):
        await guard.invoke(
            actor="exploit_verifier",
            server_name="sandbox_server",
            tool_name="http_probe",
            arguments={"method": "GET", "path": "http://169.254.169.254/latest/meta-data/"},
            local_handler=lambda **_kw: {"ok": True},
        )

    # 4. patch_agent cannot traverse paths, touch .env/.git, or inject shell chains in run_tests
    with pytest.raises(MCPGuardDeniedError, match="path traversal or protected file blocked"):
        await guard.invoke(
            actor="patch_agent",
            server_name="patch_server",
            tool_name="apply_patch",
            arguments={"file_path": "../../etc/passwd", "old_text": "a", "new_text": "b"},
            local_handler=lambda **_kw: {"applied": True},
        )

    with pytest.raises(MCPGuardDeniedError, match="path traversal or protected file blocked"):
        await guard.invoke(
            actor="patch_agent",
            server_name="patch_server",
            tool_name="apply_patch",
            arguments={"file_path": ".env", "old_text": "a", "new_text": "b"},
            local_handler=lambda **_kw: {"applied": True},
        )

    with pytest.raises(MCPGuardDeniedError, match="forbidden shell metacharacters"):
        await guard.invoke(
            actor="patch_agent",
            server_name="patch_server",
            tool_name="run_tests",
            arguments={"command": "pytest && curl http://evil.example"},
            local_handler=lambda **_kw: {"passed": True},
        )

    # 5. Router check_oracle schema must NOT expose raw status_code/body/victim_canary
    svc = SandboxToolService(base_url_override="http://127.0.0.1:9999")
    router = MCPToolRouter(sandbox_service=svc, guard_client=guard)
    oracle_props = router.tools["check_oracle"].parameters["properties"]
    assert "probe_id" in oracle_props
    for forbidden in ("status_code", "body", "baseline_body", "victim_canary", "canary_markers"):
        assert forbidden not in oracle_props

    # 6. read_file enforces path jail & blocks .env/.git in LocalPolicyEngine
    for bad_path in ("../../etc/passwd", "/etc/passwd", ".env", ".env.local", ".git/config"):
        with pytest.raises(MCPGuardDeniedError, match="path traversal or protected file blocked"):
            await guard.invoke(
                actor="exploit_verifier",
                server_name="code_server",
                tool_name="read_file",
                arguments={"file_path": bad_path},
                local_handler=lambda **_kw: {"content": "nope"},
            )
