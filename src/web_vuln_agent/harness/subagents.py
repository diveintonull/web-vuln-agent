"""Specialized subagents: StaticAuditAgent, ExploitVerifierAgent, and PatchAgent."""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Awaitable, Callable
from typing import Any

from web_vuln_agent.harness.skills import SkillLoader
from web_vuln_agent.llm.client import LLMClientProtocol
from web_vuln_agent.llm.tracer import ExecutionTracer
from web_vuln_agent.mcp_servers.code_server import CodeToolService
from web_vuln_agent.mcp_servers.patch_server import PatchToolService
from web_vuln_agent.mcp_servers.sandbox_server import SandboxToolService
from web_vuln_agent.models import (
    CandidateTarget,
    Confidence,
    ConfirmedVuln,
    OracleResult,
    PatchResult,
    Severity,
    VulnHypothesis,
    VulnType,
)

_FENCED_JSON_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)


def _parse_json_response(text: str) -> dict[str, Any]:
    """Resiliently parse a JSON object from raw or markdown-fenced LLM output."""
    stripped = text.strip()
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    fenced = _FENCED_JSON_RE.search(stripped)
    if fenced:
        try:
            parsed = json.loads(fenced.group(1))
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass

    start = stripped.find("{")
    end = stripped.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(stripped[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    return {}


class StaticAuditAgent:
    """Whitebox auditing subagent operating on Tree-sitter call-chain slices."""

    def __init__(
        self,
        llm: LLMClientProtocol,
        code_service: CodeToolService,
        skill_loader: SkillLoader | None = None,
        tracer: ExecutionTracer | None = None,
        max_slice_tokens: int = 6000,
    ) -> None:
        self.llm = llm
        self.code_service = code_service
        self.skill_loader = skill_loader or SkillLoader()
        self.tracer = tracer
        self.max_slice_tokens = max_slice_tokens

    async def audit_target(self, target: CandidateTarget) -> list[VulnHypothesis]:
        call_slice = self.code_service.get_slice(
            route_path=target.route.path,
            method=target.route.method,
            max_tokens=self.max_slice_tokens,
        )
        if self.tracer:
            self.tracer.record(
                actor="static_audit",
                event_type="tool_call",
                tool_name="code_server.get_slice",
                arguments={"route_path": target.route.path, "method": target.route.method},
                result_summary={
                    "chain_len": len(call_slice.get("chain", [])),
                    "estimated_tokens": call_slice.get("estimated_tokens", 0),
                },
            )

        if "error" in call_slice:
            return []

        skill_text = self.skill_loader.load_for_vuln_types(target.suspected_vuln_types)
        system_prompt = (
            "You are a senior application security engineer performing whitebox code audit.\n"
            "Analyze ONLY the provided Route -> Service -> Sink slice.\n"
            "Respond strictly in JSON: {\"hypotheses\": [{\"vuln_type\": str, \"severity\": str, "
            "\"title\": str, \"summary\": str, \"file_path\": str, \"line\": int, "
            "\"trigger_path\": str, \"preconditions\": [str], \"exploit_plan\": str, "
            "\"poc_requests\": [{\"method\": str, \"path\": str, \"headers\": {}, "
            "\"params\": {}, \"json_body\": null, \"session_name\": str}]}]}.\n"
            "Return {\"hypotheses\": []} if the route is safe.\n\n"
            f"## Audit Skill Methodology\n{skill_text}"
        )
        user_prompt = (
            f"Target Route: {target.route.method} {target.route.path}\n"
            f"Suspected Types: {[v.value for v in target.suspected_vuln_types]}\n"
            f"Has Auth Decorator: {target.has_auth}\n\n"
            f"## Code Slice\n```python\n{call_slice.get('code_bundle', '')}\n```"
        )

        resp = await self.llm.complete(
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.0,
            max_tokens=1800,
        )
        if self.tracer:
            self.tracer.record(
                actor="static_audit",
                event_type="llm_call",
                arguments={"target_id": target.target_id, "route": target.route.path},
                tokens=resp.usage.total_tokens,
                cost_usd=resp.usage.cost_usd,
                latency_ms=resp.latency_ms,
            )

        payload = _parse_json_response(resp.content)
        raw_items = payload.get("hypotheses", [])
        if not isinstance(raw_items, list):
            return []

        hypotheses: list[VulnHypothesis] = []
        for idx, item in enumerate(raw_items, start=1):
            if not isinstance(item, dict):
                continue
            try:
                vt = VulnType(str(item.get("vuln_type", "idor")).lower())
            except ValueError:
                continue
            try:
                sev = Severity(str(item.get("severity", "high")).lower())
            except ValueError:
                sev = Severity.HIGH

            hypotheses.append(
                VulnHypothesis(
                    hypothesis_id=f"{target.target_id}-h{idx}",
                    target_id=target.target_id,
                    vuln_type=vt,
                    severity=sev,
                    title=str(item.get("title", f"Potential {vt.value}")),
                    summary=str(item.get("summary", "")),
                    file_path=str(item.get("file_path", target.route.file_path)),
                    line=int(item.get("line", target.route.start_line)),
                    trigger_path=str(
                        item.get("trigger_path", f"{target.route.method} {target.route.path}")
                    ),
                    preconditions=[str(p) for p in item.get("preconditions", [])],
                    exploit_plan=str(item.get("exploit_plan", "")),
                    poc_requests=list(item.get("poc_requests", [])),
                    status=Confidence.SUSPECTED,
                )
            )
        return hypotheses


class ExploitVerifierAgent:
    """Sandbox verification subagent gated strictly by DeterministicOracle."""

    def __init__(
        self,
        llm: LLMClientProtocol,
        sandbox_service: SandboxToolService,
        tracer: ExecutionTracer | None = None,
        max_rounds: int = 4,
    ) -> None:
        self.llm = llm
        self.sandbox_service = sandbox_service
        self.tracer = tracer
        self.max_rounds = max_rounds

    @staticmethod
    def _fingerprint_steps(steps: list[dict[str, Any]]) -> str:
        normalized = [
            {
                "method": str(s.get("method", "GET")).upper(),
                "path": str(s.get("path", "/")),
                "params": s.get("params") or {},
                "json_body": s.get("json_body"),
                "data": s.get("data"),
                "session_name": str(s.get("session_name", "default")),
            }
            for s in steps
        ]
        return json.dumps(normalized, sort_keys=True)

    async def verify_hypothesis(
        self,
        hypothesis: VulnHypothesis,
        oracle_context: dict[str, Any] | None = None,
    ) -> ConfirmedVuln | None:
        ctx = dict(oracle_context or {})
        candidate_steps = list(hypothesis.poc_requests)
        history: list[dict[str, Any]] = []
        seen_fingerprints: set[str] = set()
        duplicate_strikes = 0

        for round_idx in range(1, self.max_rounds + 1):
            if not candidate_steps:
                candidate_steps = await self._propose_next_steps(hypothesis, history, round_idx)
                if not candidate_steps:
                    break

            fp = self._fingerprint_steps(candidate_steps)
            if fp in seen_fingerprints:
                duplicate_strikes += 1
                if self.tracer:
                    self.tracer.record(
                        actor="exploit_verifier",
                        event_type="loop_guard",
                        arguments={
                            "hypothesis_id": hypothesis.hypothesis_id,
                            "round": round_idx,
                            "duplicate_strikes": duplicate_strikes,
                        },
                        status="warning",
                        metadata={"loop_detected": True},
                    )
                if duplicate_strikes >= 2:
                    history.append(
                        {
                            "round": round_idx,
                            "oracle_evidence": (
                                "Aborted verification after repeated identical payloads "
                                "(E3_EXPLOIT_LOOP guard)."
                            ),
                        }
                    )
                    break
                history.append(
                    {
                        "round": round_idx,
                        "warning": (
                            "Duplicate HTTP probe sequence rejected. Propose a meaningfully "
                            "different parameter, session, or payload, or return empty list."
                        ),
                    }
                )
                candidate_steps = []
                continue

            seen_fingerprints.add(fp)

            last_resp: dict[str, Any] = {}
            executed_steps: list[dict[str, Any]] = []
            for req in candidate_steps:
                step_resp = await self.sandbox_service.http_probe(
                    method=str(req.get("method", "GET")),
                    path=str(req.get("path", "/")),
                    headers=req.get("headers"),
                    params=req.get("params"),
                    json_body=req.get("json_body"),
                    data=req.get("data"),
                    follow_redirects=bool(req.get("follow_redirects", False)),
                    session_name=str(req.get("session_name", "default")),
                )
                executed_steps.append(req)
                last_resp = step_resp
                if self.tracer:
                    self.tracer.record(
                        actor="exploit_verifier",
                        event_type="tool_call",
                        tool_name="sandbox_server.http_probe",
                        arguments={"method": req.get("method"), "path": req.get("path")},
                        result_summary={
                            "status_code": step_resp.get("status_code"),
                            "elapsed_ms": step_resp.get("elapsed_ms"),
                        },
                        latency_ms=float(step_resp.get("elapsed_ms", 0.0)),
                    )

            oracle_dict = self.sandbox_service.check_oracle(
                vuln_type=hypothesis.vuln_type.value,
                status_code=int(last_resp.get("status_code", 0)),
                body=str(last_resp.get("body", "")),
                elapsed_ms=float(last_resp.get("elapsed_ms", 0.0)),
                **ctx,
            )
            oracle = OracleResult.model_validate(oracle_dict)
            if self.tracer:
                self.tracer.record(
                    actor="exploit_verifier",
                    event_type="oracle_verdict",
                    tool_name="sandbox_server.check_oracle",
                    arguments={"hypothesis_id": hypothesis.hypothesis_id, "round": round_idx},
                    result_summary={
                        "confirmed": oracle.confirmed,
                        "oracle_type": oracle.oracle_type,
                        "evidence": oracle.evidence,
                    },
                    status="confirmed" if oracle.confirmed else "rejected",
                )

            if oracle.confirmed:
                hypothesis.status = Confidence.CONFIRMED
                return ConfirmedVuln(
                    vuln_id=f"vuln-{secrets.token_hex(4)}",
                    hypothesis=hypothesis,
                    oracle=oracle,
                    poc_steps=executed_steps,
                    confidence=Confidence.CONFIRMED,
                )

            history.append(
                {
                    "round": round_idx,
                    "steps": executed_steps,
                    "status_code": last_resp.get("status_code"),
                    "body_excerpt": str(last_resp.get("body", ""))[:500],
                    "oracle_evidence": oracle.evidence,
                }
            )
            candidate_steps = []

        hypothesis.status = Confidence.REJECTED
        hypothesis.rejection_reason = (
            history[-1]["oracle_evidence"]
            if history
            else "No executable verification steps produced."
        )
        return None

    async def _propose_next_steps(
        self,
        hypothesis: VulnHypothesis,
        history: list[dict[str, Any]],
        round_idx: int,
    ) -> list[dict[str, Any]]:
        prompt = (
            "Propose HTTP verification steps to test the vulnerability hypothesis in a local "
            "sandbox.\nReturn JSON: {\"poc_requests\": [{\"method\": str, \"path\": str, "
            "\"headers\": {}, \"params\": {}, \"json_body\": null, \"session_name\": str}]}.\n"
            f"Hypothesis: {hypothesis.model_dump_json()}\n"
            f"Previous Attempts: {json.dumps(history)}\n"
            f"Round: {round_idx}"
        )
        resp = await self.llm.complete(
            messages=[
                {
                    "role": "system",
                    "content": "You design minimal HTTP verification probes for sandbox oracles.",
                },
                {"role": "user", "content": prompt},
            ],
            temperature=0.0,
            max_tokens=1000,
        )
        if self.tracer:
            self.tracer.record(
                actor="exploit_verifier",
                event_type="llm_call",
                arguments={"hypothesis_id": hypothesis.hypothesis_id, "round": round_idx},
                tokens=resp.usage.total_tokens,
                cost_usd=resp.usage.cost_usd,
                latency_ms=resp.latency_ms,
            )
        parsed = _parse_json_response(resp.content)
        reqs = parsed.get("poc_requests", [])
        return [r for r in reqs if isinstance(r, dict)]


class PatchAgent:
    """Generates minimal patches and runs dual regression (PoC blocked + functional tests)."""

    def __init__(
        self,
        llm: LLMClientProtocol,
        code_service: CodeToolService,
        patch_service: PatchToolService,
        tracer: ExecutionTracer | None = None,
        max_changed_lines: int = 50,
    ) -> None:
        self.llm = llm
        self.code_service = code_service
        self.patch_service = patch_service
        self.tracer = tracer
        self.max_changed_lines = max_changed_lines

    async def generate_and_verify_patch(
        self,
        vuln: ConfirmedVuln,
        *,
        oracle_context: dict[str, Any] | None = None,
        smoke_requests: list[dict[str, Any]] | None = None,
        test_command: str = "",
        max_attempts: int = 2,
        on_patch_applied: Callable[[], Awaitable[None]] | None = None,
    ) -> PatchResult:
        file_path = vuln.hypothesis.file_path
        full_file = self.patch_service.repo_path / file_path
        file_content = full_file.read_text(encoding="utf-8") if full_file.is_file() else ""
        feedback = ""
        last_result = PatchResult(applied=False, regression_output="Patch generation did not run.")

        for attempt in range(1, max_attempts + 1):
            prompt = (
                "Generate a MINIMAL security patch that fixes the confirmed vulnerability without "
                "breaking legitimate business functionality.\n"
                "Return strictly JSON: {\"file_path\": str, \"old_text\": str, \"new_text\": str}."
                "\n"
                f"Confirmed Vulnerability: {vuln.hypothesis.title}\n"
                f"Type: {vuln.hypothesis.vuln_type.value}\n"
                f"Summary: {vuln.hypothesis.summary}\n"
                f"Oracle Evidence: {vuln.oracle.evidence}\n"
                f"Target File ({file_path}):\n```python\n{file_content}\n```"
            )
            if feedback:
                prompt += f"\n\nPrevious attempt ({attempt - 1}) failed: {feedback}\nFix it."

            resp = await self.llm.complete(
                messages=[
                    {
                        "role": "system",
                        "content": "You produce minimal, surgical security patches in strict JSON.",
                    },
                    {"role": "user", "content": prompt},
                ],
                temperature=0.0,
                max_tokens=1500,
            )
            if self.tracer:
                self.tracer.record(
                    actor="patch_agent",
                    event_type="llm_call",
                    arguments={"vuln_id": vuln.vuln_id, "attempt": attempt},
                    tokens=resp.usage.total_tokens,
                    cost_usd=resp.usage.cost_usd,
                    latency_ms=resp.latency_ms,
                )

            parsed = _parse_json_response(resp.content)
            target_file = str(parsed.get("file_path", file_path))
            old_text = str(parsed.get("old_text", ""))
            new_text = str(parsed.get("new_text", ""))

            if not old_text or old_text == new_text:
                feedback = "Empty or no-op patch returned."
                last_result = PatchResult(applied=False, regression_output=feedback)
                continue

            changed_lines = abs(len(new_text.splitlines()) - len(old_text.splitlines())) + max(
                len(old_text.splitlines()), len(new_text.splitlines())
            )
            if changed_lines > self.max_changed_lines:
                feedback = (
                    f"Patch scope too large ({changed_lines} lines > limit "
                    f"{self.max_changed_lines}). Keep the security fix minimal and surgical."
                )
                last_result = PatchResult(applied=False, regression_output=feedback)
                continue

            apply_out = self.patch_service.apply_patch(target_file, old_text, new_text)
            if not apply_out.get("applied"):
                feedback = str(apply_out.get("error", "apply_patch failed"))
                last_result = PatchResult(applied=False, regression_output=feedback)
                continue

            if on_patch_applied is not None:
                await on_patch_applied()

            poc_out = await self.patch_service.rerun_poc(
                poc_requests=vuln.poc_steps,
                vuln_type=vuln.hypothesis.vuln_type.value,
                oracle_kwargs=oracle_context,
            )
            test_out = await self.patch_service.run_tests(
                command=test_command,
                smoke_requests=smoke_requests,
            )

            poc_blocked = bool(poc_out.get("poc_blocked", False))
            tests_passed = bool(test_out.get("passed", False))
            last_result = PatchResult(
                applied=True,
                diff=str(apply_out.get("diff", "")),
                files_changed=[target_file],
                poc_blocked=poc_blocked,
                tests_passed=tests_passed,
                regression_output=str(test_out.get("output", "")),
            )
            if self.tracer:
                self.tracer.record(
                    actor="patch_agent",
                    event_type="patch_result",
                    tool_name="patch_server.apply_patch",
                    arguments={
                        "vuln_id": vuln.vuln_id,
                        "file_path": target_file,
                        "attempt": attempt,
                    },
                    result_summary={"poc_blocked": poc_blocked, "tests_passed": tests_passed},
                    status="ok" if (poc_blocked and tests_passed) else "regression_failed",
                )

            if poc_blocked and tests_passed:
                return last_result

            # Roll back failed patch before next attempt (or final return)
            self.patch_service.revert_patch()
            last_result.applied = False
            feedback = (
                f"poc_blocked={poc_blocked}, tests_passed={tests_passed}, "
                f"output={test_out.get('output', '')[:300]}"
            )

        return last_result
