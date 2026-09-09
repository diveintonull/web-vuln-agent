"""Tests for LLM registry, JSONL tracer, skills, and E2E MVP audit orchestrator."""

from __future__ import annotations

import asyncio
import json
import shutil
from pathlib import Path
from typing import Any

from web_vuln_agent.harness import (
    AuditOrchestrator,
    ExploitVerifierAgent,
    OrchestratorConfig,
    PatchAgent,
    SkillLoader,
)
from web_vuln_agent.llm import ExecutionTracer, LLMResponse, LLMUsage, ModelRegistry, load_trace
from web_vuln_agent.mcp_servers import CodeToolService, PatchToolService, SandboxToolService
from web_vuln_agent.models import (
    Confidence,
    ConfirmedVuln,
    OracleResult,
    Stage,
    VulnHypothesis,
    VulnType,
)
from web_vuln_agent.reporting import render_markdown_report, write_markdown_report


class ScriptedMockLLM:
    """Deterministic LLM double returning scripted JSON responses for E2E harness tests."""

    def __init__(self, responses: list[str]) -> None:
        self.model_name = "mock-deepseek"
        self.total_usage = LLMUsage()
        self._responses = list(responses)
        self.calls: list[list[dict[str, Any]]] = []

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
        self.calls.append(messages)
        content = self._responses.pop(0) if self._responses else '{"hypotheses": []}'
        usage = LLMUsage(
            prompt_tokens=400,
            completion_tokens=150,
            total_tokens=550,
            cost_usd=0.000273,
        )
        self.total_usage.add(usage)
        return LLMResponse(content=content, model=self.model_name, usage=usage, latency_ms=12.5)


async def _start_demo_http_target(state_flags: dict[str, bool]) -> tuple[asyncio.Server, str]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        raw = await reader.read(4096)
        first_line = raw.decode("utf-8", errors="replace").split("\r\n")[0]
        parts = first_line.split(" ")
        path = parts[1] if len(parts) >= 2 else "/"

        if path == "/api/orders/102":
            if state_flags["patched"]:
                status, body = "403 Forbidden", '{"error": "forbidden"}'
            else:
                status = "200 OK"
                body = '{"order": {"id": 102, "secret_note": "CANARY_BOB_ORDER_SECRET_102"}}'
        elif path == "/api/orders/mine":
            status = "200 OK"
            body = '{"orders": [{"id": 101, "secret_note": "ALICE_PRIVATE_NOTE_101"}]}'
        elif path == "/health":
            status, body = "200 OK", '{"status": "ok"}'
        else:
            status, body = "404 Not Found", '{"error": "not found"}'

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
    return server, f"http://127.0.0.1:{port}"


def test_model_registry_and_skills() -> None:
    registry = ModelRegistry.from_yaml(Path("configs/models.yaml"))
    spec = registry.get("deepseek-chat")
    cost_usd = spec.compute_cost_usd(prompt_tokens=100_000, completion_tokens=20_000)
    assert cost_usd > 0
    assert registry.usd_to_rmb(cost_usd) > cost_usd

    loader = SkillLoader()
    assert len(loader.available_skills()) == 4
    text = loader.load_for_vuln_types([VulnType.IDOR, VulnType.SQLI])
    assert "IDOR & Authorization Bypass" in text
    assert "SQL Injection" in text


async def test_full_mvp_pipeline_confirm_reject_patch_and_report(
    vuln_flask_app_path: Path,
    tmp_path: Path,
) -> None:
    repo_copy = tmp_path / "target_repo"
    shutil.copytree(vuln_flask_app_path, repo_copy)
    trace_path = tmp_path / "traces" / "run-e2e.jsonl"
    report_path = tmp_path / "reports" / "audit.md"

    flags = {"patched": False}
    server, base_url = await _start_demo_http_target(flags)
    try:
        # Scripted LLM responses:
        # 1) Candidate 1 (/api/orders/<int:order_id>): fenced JSON with true IDOR + false positive
        hyp_payload = {
            "hypotheses": [
                {
                    "vuln_type": "idor",
                    "severity": "high",
                    "title": "Missing ownership check on GET /api/orders/<order_id>",
                    "summary": (
                        "fetch_order_by_id returns another user's order without owner check."
                    ),
                    "file_path": "routes/orders.py",
                    "line": 25,
                    "trigger_path": "GET /api/orders/102",
                    "poc_requests": [
                        {
                            "method": "GET",
                            "path": "/api/orders/102",
                            "headers": {"X-Auth-Token": "token-alice"},
                        }
                    ],
                },
                {
                    "vuln_type": "idor",
                    "severity": "medium",
                    "title": "Suspected leak on /api/orders/mine (intentional false positive)",
                    "summary": "Testing oracle rejection of false positive.",
                    "file_path": "routes/orders.py",
                    "line": 17,
                    "trigger_path": "GET /api/orders/mine",
                    "poc_requests": [
                        {
                            "method": "GET",
                            "path": "/api/orders/mine",
                            "headers": {"X-Auth-Token": "token-alice"},
                        }
                    ],
                },
            ]
        }
        # 2) Patch attempt 1: bad old_text to test retry loop
        bad_patch = json.dumps(
            {"file_path": "routes/orders.py", "old_text": "NON_EXISTENT", "new_text": "X"}
        )
        # 3) Patch attempt 2: valid minimal ownership patch
        good_patch = json.dumps(
            {
                "file_path": "routes/orders.py",
                "old_text": (
                    '    order = fetch_order_by_id(order_id)\n'
                    '    if order is None:\n'
                    '        return jsonify({"error": "order not found"}), 404\n'
                    '    return jsonify({"order": order})'
                ),
                "new_text": (
                    '    order = fetch_order_by_id(order_id)\n'
                    '    if order is None:\n'
                    '        return jsonify({"error": "order not found"}), 404\n'
                    '    if order["owner_id"] != g.current_user["id"]:\n'
                    '        return jsonify({"error": "forbidden"}), 403\n'
                    '    return jsonify({"order": order})'
                ),
            }
        )

        # Wrap first response in markdown json fence to test resilient parsing
        scripted = [
            f"Here are my findings:\n```json\n{json.dumps(hyp_payload)}\n```",
            '{"poc_requests": []}',  # Verifier round 2 for false-positive gives up cleanly
            bad_patch,
            good_patch,
        ]
        llm = ScriptedMockLLM(scripted)
        tracer = ExecutionTracer(run_id="run-e2e", trace_path=trace_path)
        sandbox_svc = SandboxToolService(base_url_override=base_url)

        async def reload_target() -> None:
            flags["patched"] = True

        orchestrator = AuditOrchestrator(
            repo_path=repo_copy,
            llm=llm,
            sandbox_service=sandbox_svc,
            tracer=tracer,
            config=OrchestratorConfig(
                max_candidates=1,  # Only highest-risk candidate (/api/orders/<int:order_id>)
                max_verify_rounds=2,
                oracle_context={
                    "victim_canary": "CANARY_BOB_ORDER_SECRET_102",
                    "attacker_canary": "ALICE_PRIVATE_NOTE_101",
                },
                smoke_requests=[
                    {"method": "GET", "path": "/health", "expected_status": 200},
                    {"method": "GET", "path": "/api/orders/mine", "expected_status": 200},
                ],
                on_patch_applied=reload_target,
            ),
        )

        state = await orchestrator.run()
        assert state.stage == Stage.COMPLETED
        assert len(state.confirmed_vulns) == 1
        assert len(state.rejected_hypotheses) == 1
        assert state.total_tokens > 0

        vuln = state.confirmed_vulns[0]
        assert vuln.oracle.confirmed is True
        assert vuln.patch is not None
        assert vuln.patch.applied is True
        assert vuln.patch.poc_blocked is True
        assert vuln.patch.tests_passed is True
        assert "forbidden" in vuln.patch.diff

        # Verify Markdown report output
        written = write_markdown_report(state, report_path)
        md = written.read_text(encoding="utf-8")
        assert "Missing ownership check on GET /api/orders/<order_id>" in md
        assert "CANARY_BOB_ORDER_SECRET_102" in md
        assert "curl -i -X GET" in md
        assert "Rejected Hypotheses (Filtered by Oracle)" in md
        assert render_markdown_report(state) == md

        # Verify JSONL execution trace round-trip
        events = load_trace(trace_path)
        event_types = {e.event_type for e in events}
        assert {"stage_transition", "tool_call", "llm_call", "oracle_verdict", "patch_result"} <= (
            event_types
        )
    finally:
        server.close()
        await server.wait_closed()


async def test_exploit_verifier_aborts_on_repeated_payload_loop(tmp_path: Path) -> None:
    flags = {"patched": True}  # Always returns 403
    server, base_url = await _start_demo_http_target(flags)
    trace_path = tmp_path / "loop_trace.jsonl"
    try:
        repeated_payload = json.dumps(
            {"poc_requests": [{"method": "GET", "path": "/api/orders/102"}]}
        )
        llm = ScriptedMockLLM([repeated_payload, repeated_payload, repeated_payload])
        tracer = ExecutionTracer("run-loop", trace_path)
        sandbox_svc = SandboxToolService(base_url_override=base_url)
        verifier = ExploitVerifierAgent(
            llm=llm,
            sandbox_service=sandbox_svc,
            tracer=tracer,
            max_rounds=5,
        )
        hyp = VulnHypothesis(
            hypothesis_id="h-loop",
            target_id="t1",
            vuln_type=VulnType.IDOR,
            title="Already fixed IDOR",
            summary="Should trigger loop guard instead of burning all 5 rounds.",
            file_path="routes/orders.py",
            line=25,
            trigger_path="GET /api/orders/102",
            poc_requests=[{"method": "GET", "path": "/api/orders/102"}],
        )

        result = await verifier.verify_hypothesis(
            hyp, oracle_context={"victim_canary": "CANARY_BOB_ORDER_SECRET_102"}
        )
        assert result is None
        assert hyp.status == Confidence.REJECTED
        assert "E3_EXPLOIT_LOOP" in hyp.rejection_reason
        events = load_trace(trace_path)
        assert any(e.metadata.get("loop_detected") is True for e in events)
    finally:
        server.close()
        await server.wait_closed()


async def test_patch_agent_rejects_oversized_invasive_rewrite(
    vuln_flask_app_path: Path,
    tmp_path: Path,
) -> None:
    repo_copy = tmp_path / "repo"
    shutil.copytree(vuln_flask_app_path, repo_copy)

    oversized_patch = json.dumps(
        {
            "file_path": "routes/orders.py",
            "old_text": "    return jsonify({\"order\": order})",
            "new_text": "\n".join(f"    # rewritten line {i}" for i in range(40)),
        }
    )
    llm = ScriptedMockLLM([oversized_patch])
    patch_agent = PatchAgent(
        llm=llm,
        code_service=CodeToolService(repo_copy),
        patch_service=PatchToolService(repo_copy),
        max_changed_lines=15,
    )
    vuln = ConfirmedVuln(
        vuln_id="v-size",
        hypothesis=VulnHypothesis(
            hypothesis_id="h-size",
            target_id="t1",
            vuln_type=VulnType.IDOR,
            title="IDOR",
            summary="Missing owner check",
            file_path="routes/orders.py",
            line=25,
            trigger_path="GET /api/orders/102",
        ),
        oracle=OracleResult(confirmed=True, oracle_type="idor", evidence="confirmed"),
    )

    res = await patch_agent.generate_and_verify_patch(vuln, max_attempts=1)
    assert res.applied is False
    assert "Patch scope too large" in res.regression_output
