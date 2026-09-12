"""Tests for live MCP stdio JSON-RPC transport, native ReAct tool calling, and Docker reload."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from web_vuln_agent.harness import (
    ContextManager,
    ExploitVerifierAgent,
    StaticAuditAgent,
)
from web_vuln_agent.llm import ExecutionTracer, LLMResponse, LLMUsage, ToolCall, load_trace
from web_vuln_agent.mcp_servers import (
    CodeToolService,
    MCPGuardClient,
    MCPToolRouter,
    SandboxToolService,
    connect_code_stdio_server,
)
from web_vuln_agent.models import Confidence, VulnHypothesis, VulnType
from web_vuln_agent.sandbox import DockerSandboxRunner, SandboxConfig


class ToolCallingMockLLM:
    """Mock LLM returning scripted LLMResponse instances including native ToolCalls."""

    def __init__(self, responses: list[LLMResponse]) -> None:
        self.model_name = "mock-tool-caller"
        self.total_usage = LLMUsage()
        self._responses = list(responses)
        self.seen_messages: list[list[dict[str, Any]]] = []
        self.seen_tools: list[list[dict[str, Any]] | None] = []

    async def complete(
        self,
        messages: list[dict[str, Any]],
        *,
        temperature: float = 0.0,
        max_tokens: int = 2048,
        response_format: dict[str, Any] | None = None,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str | dict[str, Any] | None = None,
    ) -> LLMResponse:
        self.seen_messages.append(list(messages))
        self.seen_tools.append(tools)
        resp = self._responses.pop(0)
        self.total_usage.add(resp.usage)
        return resp


async def test_live_mcp_stdio_code_server_protocol(
    vuln_flask_app_path: Path,
    tmp_path: Path,
) -> None:
    """Spawn the real code_server over stdio JSON-RPC and drive StaticAuditAgent through it."""
    trace_path = tmp_path / "stdio_trace.jsonl"
    tracer = ExecutionTracer("run-stdio", trace_path)
    guard = MCPGuardClient(tracer=tracer)

    async with connect_code_stdio_server(vuln_flask_app_path) as stdio_client:
        tools = await stdio_client.list_tools()
        assert {"list_routes", "get_slice", "read_symbol"} <= {t["name"] for t in tools}

        router = MCPToolRouter(
            guard_client=guard,
            stdio_clients={"code_server": stdio_client},
        )
        routes = await router.execute(
            actor="test",
            tool_name="list_routes",
            arguments={},
        )
        assert isinstance(routes, list) and len(routes) == 5

        sym = await router.execute(
            actor="test",
            tool_name="read_symbol",
            arguments={"symbol_name": "fetch_remote_preview"},
        )
        assert isinstance(sym, dict)
        assert len(sym["matches"]) == 1
        assert "urlopen" in sym["matches"][0]["source"]

        # Drive StaticAuditAgent using native ToolCall("read_symbol") over live MCP stdio!
        code_svc = CodeToolService(vuln_flask_app_path)
        target = next(
            c
            for c in code_svc.slicer.build_candidate_targets()
            if c.route.path == "/api/orders/<int:order_id>"
        )
        llm = ToolCallingMockLLM(
            [
                LLMResponse(
                    content="Let me inspect fetch_order_by_id directly.",
                    model="mock-tool-caller",
                    usage=LLMUsage(prompt_tokens=300, completion_tokens=40, total_tokens=340),
                    tool_calls=[
                        ToolCall(
                            id="call_1",
                            name="read_symbol",
                            arguments={"symbol_name": "fetch_order_by_id"},
                        )
                    ],
                ),
                LLMResponse(
                    content=json.dumps(
                        {
                            "hypotheses": [
                                {
                                    "vuln_type": "idor",
                                    "severity": "high",
                                    "title": "IDOR in get_order_detail",
                                    "summary": "No owner_id filter in fetch_order_by_id.",
                                    "file_path": "routes/orders.py",
                                    "line": 25,
                                    "trigger_path": "GET /api/orders/102",
                                }
                            ]
                        }
                    ),
                    model="mock-tool-caller",
                    usage=LLMUsage(prompt_tokens=500, completion_tokens=100, total_tokens=600),
                ),
            ]
        )

        agent = StaticAuditAgent(
            llm=llm,
            code_service=code_svc,
            tracer=tracer,
            tool_router=router,
        )
        hyps = await agent.audit_target(target)
        assert len(hyps) == 1
        assert hyps[0].vuln_type == VulnType.IDOR
        # Confirm round 2 received the real MCP stdio tool output message
        assert any(
            m.get("role") == "tool" and "fetch_order_by_id" in str(m.get("content"))
            for m in llm.seen_messages[1]
        )

    events = load_trace(trace_path)
    assert any(e.tool_name == "code_server.read_symbol" for e in events)


async def test_verifier_native_tool_calling_and_live_compaction() -> None:
    """Verify ExploitVerifierAgent executes native http_probe + check_oracle with compaction."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        raw = await reader.read(4096)
        path = raw.decode("utf-8", errors="replace").split("\r\n")[0].split(" ")[1]
        if path == "/api/orders/102":
            body = '{"order": {"secret_note": "CANARY_BOB_ORDER_SECRET_102"}}'
            status = "200 OK"
        else:
            body = '{"error": "not found"}'
            status = "404 Not Found"
        resp = (
            f"HTTP/1.1 {status}\r\n"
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
    try:
        sandbox_svc = SandboxToolService(base_url_override=f"http://127.0.0.1:{port}")
        # Set tight max_turns=2 so ContextManager compacts automatically between round 1 and 2
        cm = ContextManager(max_turns=2, keep_recent_turns=2)
        llm = ToolCallingMockLLM(
            [
                LLMResponse(
                    content="",
                    model="mock-tool-caller",
                    usage=LLMUsage(prompt_tokens=200, completion_tokens=30, total_tokens=230),
                    tool_calls=[
                        ToolCall(
                            id="tc_probe",
                            name="http_probe",
                            arguments={"method": "GET", "path": "/api/orders/102"},
                        )
                    ],
                ),
                LLMResponse(
                    content="",
                    model="mock-tool-caller",
                    usage=LLMUsage(prompt_tokens=220, completion_tokens=35, total_tokens=255),
                    tool_calls=[
                        ToolCall(
                            id="tc_oracle",
                            name="check_oracle",
                            arguments={
                                "vuln_type": "idor",
                                "status_code": 200,
                                "body": '{"order": {"secret_note": "CANARY_BOB_ORDER_SECRET_102"}}',
                            },
                        )
                    ],
                ),
            ]
        )
        verifier = ExploitVerifierAgent(
            llm=llm,
            sandbox_service=sandbox_svc,
            context_manager=cm,
            max_rounds=4,
        )
        hyp = VulnHypothesis(
            hypothesis_id="h-native",
            target_id="t1",
            vuln_type=VulnType.IDOR,
            title="IDOR via native tool calls",
            summary="Tests native http_probe + check_oracle.",
            file_path="routes/orders.py",
            line=25,
            trigger_path="GET /api/orders/102",
        )
        confirmed = await verifier.verify_hypothesis(
            hyp,
            oracle_context={"victim_canary": "CANARY_BOB_ORDER_SECRET_102"},
            notes_text="# Workspace Notes\n- Testing IDOR",
        )
        assert confirmed is not None
        assert hyp.status == Confidence.CONFIRMED
        assert confirmed.oracle.confirmed is True
        # Round 2 messages should include compacted workspace notes summary
        assert any(
            "Context Compacted" in str(m.get("content", "")) for m in llm.seen_messages[1]
        )
    finally:
        server.close()
        await server.wait_closed()


async def test_docker_runner_rebuild_and_restart(
    vuln_flask_app_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_c1 = MagicMock()
    fake_c1.id = "cid-old"
    fake_c1.attrs = {
        "NetworkSettings": {
            "Networks": {"wva-net-1": {"IPAddress": "172.20.0.2", "Gateway": "172.20.0.1"}}
        }
    }
    fake_c2 = MagicMock()
    fake_c2.id = "cid-new"
    fake_c2.attrs = {
        "NetworkSettings": {
            "Networks": {"wva-net-2": {"IPAddress": "172.20.0.3", "Gateway": "172.20.0.1"}}
        }
    }
    net1, net2 = MagicMock(), MagicMock()
    net1.name, net2.name = "wva-net-1", "wva-net-2"

    fake_client = MagicMock()
    fake_client.images.build.return_value = (MagicMock(), [])
    fake_client.networks.create.side_effect = [net1, net2]
    fake_client.containers.run.side_effect = [fake_c1, fake_c2]
    fake_client.containers.get.return_value = fake_c1
    fake_client.networks.get.return_value = net1

    runner = DockerSandboxRunner(SandboxConfig(disable_outbound=True), docker_client=fake_client)

    async def ok_health(_url: str) -> None:
        return None

    monkeypatch.setattr(runner, "_wait_until_healthy", ok_health)

    sess1 = await runner.start(vuln_flask_app_path)
    assert sess1.base_url == "http://172.20.0.2:5000"
    assert sess1.gateway_ip == "172.20.0.1"

    sess2 = await runner.rebuild_and_restart(sess1)
    assert sess2.container_id == "cid-new"
    assert sess2.base_url == "http://172.20.0.3:5000"
    fake_c1.remove.assert_called_once_with(force=True)
    net1.remove.assert_called_once()
