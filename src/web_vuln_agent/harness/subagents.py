"""Specialized ReAct tool-calling subagents: StaticAudit, ExploitVerifier, and PatchAgent."""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Awaitable, Callable
from typing import Any

from web_vuln_agent.harness.context_manager import ContextManager
from web_vuln_agent.harness.skills import SkillLoader
from web_vuln_agent.llm.client import LLMClientProtocol
from web_vuln_agent.llm.tracer import ExecutionTracer
from web_vuln_agent.mcp_servers.client import MCPToolRouter
from web_vuln_agent.mcp_servers.code_server import CodeToolService
from web_vuln_agent.mcp_servers.guard_proxy import MCPGuardClient, MCPGuardDeniedError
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


_VULN_TYPE_ALIASES: dict[str, VulnType] = {
    "idor": VulnType.IDOR,
    "bola": VulnType.IDOR,
    "broken_object_level_authorization": VulnType.IDOR,
    "authz_bypass": VulnType.AUTHZ_BYPASS,
    "auth_bypass": VulnType.AUTHZ_BYPASS,
    "broken_access_control": VulnType.AUTHZ_BYPASS,
    "privilege_escalation": VulnType.AUTHZ_BYPASS,
    "jwt": VulnType.AUTHZ_BYPASS,
    "sqli": VulnType.SQLI,
    "sql_injection": VulnType.SQLI,
    "nosqli": VulnType.NOSQLI,
    "nosql_injection": VulnType.NOSQLI,
    "ssrf": VulnType.SSRF,
    "server_side_request_forgery": VulnType.SSRF,
    "path_traversal": VulnType.PATH_TRAVERSAL,
    "lfi": VulnType.PATH_TRAVERSAL,
    "directory_traversal": VulnType.PATH_TRAVERSAL,
    "arbitrary_file_read": VulnType.PATH_TRAVERSAL,
    "xxe": VulnType.PATH_TRAVERSAL,
    "cmd_injection": VulnType.CMD_INJECTION,
    "command_injection": VulnType.CMD_INJECTION,
    "os_command_injection": VulnType.CMD_INJECTION,
    "rce": VulnType.CMD_INJECTION,
    "code_injection": VulnType.CMD_INJECTION,
    "ssti": VulnType.SSTI,
    "template_injection": VulnType.SSTI,
    "server_side_template_injection": VulnType.SSTI,
    "deserialization": VulnType.DESERIALIZATION,
    "insecure_deserialization": VulnType.DESERIALIZATION,
    "pickle": VulnType.DESERIALIZATION,
}


def _normalize_vuln_type(raw: Any) -> VulnType | None:
    key = str(raw or "").strip().lower().replace("-", "_").replace(" ", "_")
    if key in _VULN_TYPE_ALIASES:
        return _VULN_TYPE_ALIASES[key]
    try:
        return VulnType(key)
    except ValueError:
        return None


class StaticAuditAgent:
    """Whitebox auditing subagent operating via multi-turn tool calls over code_server."""

    def __init__(
        self,
        llm: LLMClientProtocol,
        code_service: CodeToolService,
        skill_loader: SkillLoader | None = None,
        tracer: ExecutionTracer | None = None,
        tool_router: MCPToolRouter | None = None,
        context_manager: ContextManager | None = None,
        max_slice_tokens: int = 6000,
        max_tool_rounds: int = 4,
    ) -> None:
        self.llm = llm
        self.code_service = code_service
        self.skill_loader = skill_loader or SkillLoader()
        self.tracer = tracer
        self.tool_router = tool_router or MCPToolRouter(
            code_service=code_service,
            guard_client=MCPGuardClient(tracer=tracer),
        )
        self.context_manager = context_manager or ContextManager()
        self.max_slice_tokens = max_slice_tokens
        self.max_tool_rounds = max_tool_rounds

    async def audit_target(
        self,
        target: CandidateTarget,
        *,
        notes_text: str = "",
    ) -> list[VulnHypothesis]:
        call_slice = await self.tool_router.execute(
            actor="static_audit",
            tool_name="get_slice",
            arguments={
                "route_path": target.route.path,
                "method": target.route.method,
                "max_tokens": self.max_slice_tokens,
            },
        )
        if not isinstance(call_slice, dict) or "error" in call_slice:
            return []

        skill_text = self.skill_loader.load_for_vuln_types(target.suspected_vuln_types)
        route_lines = [
            f"- {r.method} {r.path} -> {r.handler_name} ({r.file_path}:{r.start_line})"
            for r in self.code_service.index.routes[:25]
        ]
        repo_files = self.code_service.list_files(max_files=30).get("files", [])
        system_prompt = (
            "You are a senior application security engineer performing whitebox code audit.\n"
            "The Route -> Service -> Sink slice (including module globals and startup hooks) for "
            "the target route is ALREADY provided below — do NOT re-call `get_slice` for the same "
            "route. Check both direct sinks AND cross-route vulnerabilities (e.g. missing auth on "
            "tenant/resource endpoints when login/token routes exist, or SSRF targeting internal "
            "localhost-only routes). Call `read_symbol`, `get_slice` (for OTHER routes), or "
            "`read_file` (for templates, Dockerfile, startup scripts, or config) only if needed.\n"
            "When finished, respond strictly in JSON: {\"hypotheses\": [{\"vuln_type\": str, "
            "\"severity\": str, \"title\": str, \"summary\": str, \"file_path\": str, "
            "\"line\": int, \"trigger_path\": str, \"preconditions\": [str], "
            "\"exploit_plan\": str, \"poc_requests\": [{\"method\": str, \"path\": str, "
            "\"headers\": {}, \"params\": {}, \"json_body\": null, \"data\": null, "
            "\"follow_redirects\": false, \"session_name\": str}]}]}.\n"
            "Allowed vuln_type values: idor, authz_bypass, sqli, nosqli, ssrf, "
            "path_traversal, cmd_injection, ssti, deserialization.\n"
            "Return {\"hypotheses\": []} if the route is safe.\n\n"
            f"## Audit Skill Methodology\n{skill_text}"
        )
        user_prompt = (
            f"Target Route: {target.route.method} {target.route.path}\n"
            f"Suspected Types: {[v.value for v in target.suspected_vuln_types]}\n"
            f"Has Auth Decorator: {target.has_auth}\n\n"
            f"## Route Inventory ({len(self.code_service.index.routes)} total)\n"
            + ("\n".join(route_lines) if route_lines else "(none)")
            + f"\n\n## Repository Files\n{', '.join(repo_files)}\n\n"
            f"## Code Slice\n```python\n{call_slice.get('code_bundle', '')}\n```"
        )

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]
        tool_schemas = self.tool_router.openai_schemas(
            ["list_routes", "read_symbol", "get_slice", "list_files", "read_file"]
        )
        final_content = ""

        for round_idx in range(1, self.max_tool_rounds + 1):
            messages = self.context_manager.compact_messages(messages, notes_text=notes_text)
            resp = await self.llm.complete(
                messages=messages,
                temperature=0.0,
                max_tokens=1800,
                tools=tool_schemas if round_idx < self.max_tool_rounds else None,
            )
            if self.tracer:
                self.tracer.record(
                    actor="static_audit",
                    event_type="llm_call",
                    arguments={
                        "target_id": target.target_id,
                        "route": target.route.path,
                        "round": round_idx,
                        "tool_calls": [tc.name for tc in resp.tool_calls],
                    },
                    tokens=resp.usage.total_tokens,
                    cost_usd=resp.usage.cost_usd,
                    latency_ms=resp.latency_ms,
                )

            if not resp.tool_calls:
                final_content = resp.content
                break

            messages.append(
                {
                    "role": "assistant",
                    "content": resp.content,
                    "tool_calls": resp.raw_tool_calls
                    or [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {
                                "name": tc.name,
                                "arguments": json.dumps(tc.arguments),
                            },
                        }
                        for tc in resp.tool_calls
                    ],
                }
            )
            for tc in resp.tool_calls:
                tool_out = await self.tool_router.execute(
                    actor="static_audit",
                    tool_name=tc.name,
                    arguments=tc.arguments,
                )
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "name": tc.name,
                        "content": json.dumps(tool_out, default=str)[:8192],
                    }
                )

        payload = _parse_json_response(final_content)
        raw_items = payload.get("hypotheses", [])
        if not isinstance(raw_items, list):
            return []

        hypotheses: list[VulnHypothesis] = []
        for idx, item in enumerate(raw_items, start=1):
            if not isinstance(item, dict):
                continue
            vt = _normalize_vuln_type(item.get("vuln_type", "idor"))
            if vt is None:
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
    """Sandbox verification subagent using native tool-calling gated by DeterministicOracle."""

    def __init__(
        self,
        llm: LLMClientProtocol,
        sandbox_service: SandboxToolService,
        tracer: ExecutionTracer | None = None,
        tool_router: MCPToolRouter | None = None,
        context_manager: ContextManager | None = None,
        max_rounds: int = 4,
    ) -> None:
        self.llm = llm
        self.sandbox_service = sandbox_service
        self.tracer = tracer
        self.tool_router = tool_router or MCPToolRouter(
            sandbox_service=sandbox_service,
            guard_client=MCPGuardClient(tracer=tracer),
        )
        self.context_manager = context_manager or ContextManager()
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
        *,
        notes_text: str = "",
    ) -> ConfirmedVuln | None:
        ctx = dict(oracle_context or {})
        # Bind trusted ground-truth oracle context strictly on the server side (never LLM args)
        self.sandbox_service.set_oracle_context(ctx)
        candidate_steps = list(hypothesis.poc_requests)
        history: list[dict[str, Any]] = []
        seen_fingerprints: set[str] = set()
        duplicate_strikes = 0
        executed_probes: list[dict[str, Any]] = []

        flag_hint = ""
        if ctx.get("flag_capture_required"):
            flag_hint = (
                " This target contains a runtime secret flag (e.g., in a file, env var, DB row, "
                "or privileged endpoint). If you are unsure of credentials, form field names, "
                "internal routes, or where the flag is stored, inspect repo files (`list_files`, "
                "`read_file` on Dockerfile/templates/scripts, `list_routes`, `read_symbol`) "
                "instead of guessing blindly. Exploit the vulnerability via `http_probe` until "
                "the flag appears in an HTTP response, then call `check_oracle` with that "
                "`probe_id`."
            )
        identity_hint = ""
        if self.sandbox_service.identity_bound:
            identity_hint = (
                f" Server-bound identities are active: {self.sandbox_service.identity_names} "
                "(plus 'anonymous'). Pass ONLY `session_name` to select an identity — NEVER "
                "set Authorization/Cookie/X-Auth-Token headers manually, and always record a "
                "same-identity `baseline_probe_id` before calling `check_oracle` for IDOR."
            )
        verifier_tool_names = [
            "http_probe",
            "start_oob_listener",
            "get_ssti_challenge",
            "check_oracle",
        ]
        for ro_tool in ("list_files", "read_file", "list_routes", "read_symbol"):
            if ro_tool in self.tool_router.tools:
                verifier_tool_names.append(ro_tool)
        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": (
                    "You verify web vulnerability hypotheses inside a local isolated sandbox. "
                    "Use `http_probe` (returns a server-side `probe_id`), `start_oob_listener`, "
                    "`get_ssti_challenge` (required for SSTI >=6-digit server operands), "
                    "and `check_oracle(vuln_type, probe_id, ...)` to gather deterministic oracle "
                    "evidence. Never pass raw HTTP bodies, status codes, or canaries to "
                    "`check_oracle`, and never repeat identical failing probes."
                    + identity_hint
                    + flag_hint
                ),
            },
            {
                "role": "user",
                "content": (
                    f"Hypothesis: {hypothesis.model_dump_json()}\n"
                    f"Oracle Context Keys: "
                    f"{sorted(k for k in ctx if k != 'flag_secret')}"
                ),
            },
        ]
        tool_schemas = self.tool_router.openai_schemas(verifier_tool_names)

        for round_idx in range(1, self.max_rounds + 1):
            # 1. If we already have candidate HTTP steps (e.g. from static audit), execute them
            if candidate_steps:
                fp = self._fingerprint_steps(candidate_steps)
                if fp in seen_fingerprints:
                    duplicate_strikes += 1
                    self._record_loop_guard(hypothesis.hypothesis_id, round_idx, duplicate_strikes)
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
                                "different parameter, session, or payload, or stop."
                            ),
                        }
                    )
                    candidate_steps = []
                    continue

                seen_fingerprints.add(fp)
                confirmed = await self._execute_steps_and_check(
                    hypothesis, candidate_steps, ctx, round_idx, history
                )
                if confirmed is not None:
                    return confirmed
                messages.append(
                    {
                        "role": "user",
                        "content": f"Round {round_idx} observation: {json.dumps(history[-1])}",
                    }
                )
                candidate_steps = []
                continue

            # 2. Ask LLM via native tool-calling (with context compaction) for next actions
            messages = self.context_manager.compact_messages(messages, notes_text=notes_text)
            resp = await self.llm.complete(
                messages=messages,
                temperature=0.0,
                max_tokens=1200,
                tools=tool_schemas,
            )
            if self.tracer:
                self.tracer.record(
                    actor="exploit_verifier",
                    event_type="llm_call",
                    arguments={
                        "hypothesis_id": hypothesis.hypothesis_id,
                        "round": round_idx,
                        "tool_calls": [tc.name for tc in resp.tool_calls],
                    },
                    tokens=resp.usage.total_tokens,
                    cost_usd=resp.usage.cost_usd,
                    latency_ms=resp.latency_ms,
                )

            if resp.tool_calls:
                messages.append(
                    {
                        "role": "assistant",
                        "content": resp.content,
                        "tool_calls": resp.raw_tool_calls
                        or [
                            {
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": json.dumps(tc.arguments),
                                },
                            }
                            for tc in resp.tool_calls
                        ],
                    }
                )
                probe_batch = [tc.arguments for tc in resp.tool_calls if tc.name == "http_probe"]
                if probe_batch:
                    fp = self._fingerprint_steps(probe_batch)
                    if fp in seen_fingerprints:
                        duplicate_strikes += 1
                        self._record_loop_guard(
                            hypothesis.hypothesis_id, round_idx, duplicate_strikes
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
                        for tc in resp.tool_calls:
                            messages.append(
                                {
                                    "role": "tool",
                                    "tool_call_id": tc.id,
                                    "name": tc.name,
                                    "content": json.dumps(
                                        {"warning": "Duplicate probe rejected; diversify payload."}
                                    ),
                                }
                            )
                        continue
                    seen_fingerprints.add(fp)

                for tc in resp.tool_calls:
                    args = dict(tc.arguments)
                    if tc.name == "check_oracle":
                        args.setdefault("vuln_type", hypothesis.vuln_type.value)
                    try:
                        tool_out = await self.tool_router.execute(
                            actor="exploit_verifier",
                            tool_name=tc.name,
                            arguments=args,
                        )
                    except MCPGuardDeniedError as exc:
                        tool_out = {"error": str(exc), "blocked_by_guard": True}
                        history.append({"round": round_idx, "oracle_evidence": str(exc)})
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": tc.id,
                                "name": tc.name,
                                "content": json.dumps(tool_out),
                            }
                        )
                        continue
                    except Exception as exc:
                        tool_out = {"error": f"{type(exc).__name__}: {exc}"}
                        history.append({"round": round_idx, "oracle_evidence": str(exc)})
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": tc.id,
                                "name": tc.name,
                                "content": json.dumps(tool_out),
                            }
                        )
                        continue
                    if tc.name == "http_probe":
                        executed_probes.append(args)
                        if (
                            ctx.get("flag_capture_required")
                            and isinstance(tool_out, dict)
                            and tool_out.get("probe_id")
                        ):
                            auto_out = await self.tool_router.execute(
                                actor="exploit_verifier",
                                tool_name="check_oracle",
                                arguments={
                                    "vuln_type": hypothesis.vuln_type.value,
                                    "probe_id": str(tool_out["probe_id"]),
                                },
                            )
                            if isinstance(auto_out, dict):
                                auto_oracle = OracleResult.model_validate(auto_out)
                                if auto_oracle.confirmed:
                                    self._record_oracle(
                                        hypothesis.hypothesis_id, round_idx, auto_oracle
                                    )
                                    hypothesis.status = Confidence.CONFIRMED
                                    return ConfirmedVuln(
                                        vuln_id=f"vuln-{secrets.token_hex(4)}",
                                        hypothesis=hypothesis,
                                        oracle=auto_oracle,
                                        poc_steps=executed_probes
                                        or list(hypothesis.poc_requests),
                                        confidence=Confidence.CONFIRMED,
                                    )
                    elif tc.name == "check_oracle" and isinstance(tool_out, dict):
                        oracle = OracleResult.model_validate(tool_out)
                        self._record_oracle(hypothesis.hypothesis_id, round_idx, oracle)
                        if oracle.confirmed:
                            hypothesis.status = Confidence.CONFIRMED
                            return ConfirmedVuln(
                                vuln_id=f"vuln-{secrets.token_hex(4)}",
                                hypothesis=hypothesis,
                                oracle=oracle,
                                poc_steps=executed_probes or list(hypothesis.poc_requests),
                                confidence=Confidence.CONFIRMED,
                            )
                        history.append({"round": round_idx, "oracle_evidence": oracle.evidence})
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.id,
                            "name": tc.name,
                            "content": json.dumps(tool_out, default=str)[:4096],
                        }
                    )
                continue

            # 3. Fallback: plain JSON {"poc_requests": [...]} from non-tool-calling models
            parsed = _parse_json_response(resp.content)
            reqs = [r for r in parsed.get("poc_requests", []) if isinstance(r, dict)]
            if not reqs:
                break
            candidate_steps = reqs
            # Execute proposed steps immediately in this round (with loop check)
            fp = self._fingerprint_steps(candidate_steps)
            if fp in seen_fingerprints:
                duplicate_strikes += 1
                self._record_loop_guard(hypothesis.hypothesis_id, round_idx, duplicate_strikes)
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
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "Duplicate probe sequence rejected. Try a different payload or stop."
                        ),
                    }
                )
                candidate_steps = []
                continue
            seen_fingerprints.add(fp)
            confirmed = await self._execute_steps_and_check(
                hypothesis, candidate_steps, ctx, round_idx, history
            )
            if confirmed is not None:
                return confirmed
            messages.append(
                {
                    "role": "user",
                    "content": f"Round {round_idx} observation: {json.dumps(history[-1])}",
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

    async def _execute_steps_and_check(
        self,
        hypothesis: VulnHypothesis,
        steps: list[dict[str, Any]],
        ctx: dict[str, Any],
        round_idx: int,
        history: list[dict[str, Any]],
    ) -> ConfirmedVuln | None:
        last_resp: dict[str, Any] = {}
        executed_steps: list[dict[str, Any]] = []
        for req in steps:
            probe_args = {
                "method": str(req.get("method", "GET")),
                "path": str(req.get("path", "/")),
                "headers": req.get("headers"),
                "params": req.get("params"),
                "json_body": req.get("json_body"),
                "data": req.get("data"),
                "follow_redirects": bool(req.get("follow_redirects", False)),
                "session_name": str(req.get("session_name", "default")),
            }
            try:
                step_resp = await self.tool_router.execute(
                    actor="exploit_verifier",
                    tool_name="http_probe",
                    arguments=probe_args,
                )
            except Exception as exc:
                history.append(
                    {
                        "round": round_idx,
                        "steps": executed_steps,
                        "oracle_evidence": f"http_probe error: {exc}",
                    }
                )
                return None
            executed_steps.append(req)
            last_resp = step_resp if isinstance(step_resp, dict) else {}

        oracle_args: dict[str, Any] = {
            "vuln_type": hypothesis.vuln_type.value,
            "probe_id": str(last_resp.get("probe_id", "")),
        }
        for safe_key in ("expected_token", "raw_expr", "evaluated_marker", "leaked_marker"):
            if safe_key in ctx:
                oracle_args[safe_key] = ctx[safe_key]

        oracle_dict = await self.tool_router.execute(
            actor="exploit_verifier",
            tool_name="check_oracle",
            arguments=oracle_args,
        )
        oracle = OracleResult.model_validate(oracle_dict)
        self._record_oracle(hypothesis.hypothesis_id, round_idx, oracle)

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
        return None

    def _record_loop_guard(self, hyp_id: str, round_idx: int, strikes: int) -> None:
        if self.tracer:
            self.tracer.record(
                actor="exploit_verifier",
                event_type="loop_guard",
                arguments={
                    "hypothesis_id": hyp_id,
                    "round": round_idx,
                    "duplicate_strikes": strikes,
                },
                status="warning",
                metadata={"loop_detected": True},
            )

    def _record_oracle(self, hyp_id: str, round_idx: int, oracle: OracleResult) -> None:
        if self.tracer:
            self.tracer.record(
                actor="exploit_verifier",
                event_type="oracle_verdict",
                tool_name="sandbox_server.check_oracle",
                arguments={"hypothesis_id": hyp_id, "round": round_idx},
                result_summary={
                    "confirmed": oracle.confirmed,
                    "oracle_type": oracle.oracle_type,
                    "evidence": oracle.evidence,
                },
                status="confirmed" if oracle.confirmed else "rejected",
            )


class PatchAgent:
    """Generates minimal patches and runs dual regression through guarded MCPToolRouter."""

    def __init__(
        self,
        llm: LLMClientProtocol,
        code_service: CodeToolService,
        patch_service: PatchToolService,
        tracer: ExecutionTracer | None = None,
        tool_router: MCPToolRouter | None = None,
        context_manager: ContextManager | None = None,
        max_changed_lines: int = 50,
    ) -> None:
        self.llm = llm
        self.code_service = code_service
        self.patch_service = patch_service
        self.tracer = tracer
        self.tool_router = tool_router or MCPToolRouter(
            code_service=code_service,
            patch_service=patch_service,
            guard_client=MCPGuardClient(tracer=tracer),
        )
        self.context_manager = context_manager or ContextManager()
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
        read_tools = self.tool_router.openai_schemas(["read_symbol"])

        for attempt in range(1, max_attempts + 1):
            prompt = (
                "Generate a MINIMAL security patch that fixes the confirmed vulnerability without "
                "breaking legitimate business functionality.\n"
                "You may call `read_symbol` to inspect callers/helpers before producing the patch."
                "\nReturn strictly JSON: {\"file_path\": str, \"old_text\": str, \"new_text\": "
                "str}.\n"
                f"Confirmed Vulnerability: {vuln.hypothesis.title}\n"
                f"Type: {vuln.hypothesis.vuln_type.value}\n"
                f"Summary: {vuln.hypothesis.summary}\n"
                f"Oracle Evidence: {vuln.oracle.evidence}\n"
                f"Target File ({file_path}):\n```python\n{file_content}\n```"
            )
            if feedback:
                prompt += f"\n\nPrevious attempt ({attempt - 1}) failed: {feedback}\nFix it."

            messages: list[dict[str, Any]] = [
                {
                    "role": "system",
                    "content": "You produce minimal, surgical security patches in strict JSON.",
                },
                {"role": "user", "content": prompt},
            ]
            final_content = ""
            for sub_round in range(1, 4):
                messages = self.context_manager.compact_messages(messages)
                resp = await self.llm.complete(
                    messages=messages,
                    temperature=0.0,
                    max_tokens=1500,
                    tools=read_tools if sub_round < 3 else None,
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
                if not resp.tool_calls:
                    final_content = resp.content
                    break
                messages.append(
                    {
                        "role": "assistant",
                        "content": resp.content,
                        "tool_calls": resp.raw_tool_calls
                        or [
                            {
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": json.dumps(tc.arguments),
                                },
                            }
                            for tc in resp.tool_calls
                        ],
                    }
                )
                for tc in resp.tool_calls:
                    out = await self.tool_router.execute(
                        actor="patch_agent",
                        tool_name=tc.name,
                        arguments=tc.arguments,
                    )
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.id,
                            "name": tc.name,
                            "content": json.dumps(out, default=str)[:4096],
                        }
                    )

            parsed = _parse_json_response(final_content)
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

            apply_out = await self.tool_router.execute(
                actor="patch_agent",
                tool_name="apply_patch",
                arguments={"file_path": target_file, "old_text": old_text, "new_text": new_text},
            )
            if not isinstance(apply_out, dict) or not apply_out.get("applied"):
                err_msg = (
                    apply_out.get("error", "apply_patch failed")
                    if isinstance(apply_out, dict)
                    else "apply_patch failed"
                )
                feedback = str(err_msg)
                last_result = PatchResult(applied=False, regression_output=feedback)
                continue

            if on_patch_applied is not None:
                await on_patch_applied()

            poc_out = await self.tool_router.execute(
                actor="patch_agent",
                tool_name="rerun_poc",
                arguments={
                    "poc_requests": vuln.poc_steps,
                    "vuln_type": vuln.hypothesis.vuln_type.value,
                    "oracle_kwargs": oracle_context,
                },
            )
            test_out = await self.tool_router.execute(
                actor="patch_agent",
                tool_name="run_tests",
                arguments={"command": test_command, "smoke_requests": smoke_requests},
            )

            poc_blocked = isinstance(poc_out, dict) and bool(poc_out.get("poc_blocked", False))
            tests_passed = isinstance(test_out, dict) and bool(test_out.get("passed", False))
            test_output = str(test_out.get("output", "")) if isinstance(test_out, dict) else ""

            last_result = PatchResult(
                applied=True,
                diff=str(apply_out.get("diff", "")),
                files_changed=[target_file],
                poc_blocked=poc_blocked,
                tests_passed=tests_passed,
                regression_output=test_output,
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

            await self.tool_router.execute(
                actor="patch_agent",
                tool_name="revert_patch",
                arguments={},
            )
            last_result.applied = False
            feedback = (
                f"poc_blocked={poc_blocked}, tests_passed={tests_passed}, "
                f"output={test_output[:300]}"
            )

        return last_result
