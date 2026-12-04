"""Same-model, same-budget Vanilla ReAct coding-agent baseline for controlled A/B evaluation."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from web_vuln_agent.llm.client import LLMClientProtocol
from web_vuln_agent.llm.tracer import ExecutionTracer
from web_vuln_agent.mcp_servers.sandbox_server import SandboxToolService

_SKIP_DIRS = frozenset({".git", "__pycache__", "node_modules", ".venv", "venv"})


@dataclass
class VanillaFinding:
    vuln_type: str
    title: str
    endpoint: str
    confirmed: bool
    evidence: str = ""


@dataclass
class VanillaRunResult:
    case_id: str
    flag_captured: bool
    captured_probe_id: str | None
    findings: list[VanillaFinding] = field(default_factory=list)
    claimed_confirmed_count: int = 0
    unverified_claims: int = 0
    total_tokens: int = 0
    total_cost_usd: float = 0.0
    turns_used: int = 0
    http_probes_sent: int = 0
    error: str = ""


def _parse_json_object(text: str) -> dict[str, Any]:
    raw = text.strip()
    if raw.startswith("```"):
        lines = raw.splitlines()
        raw = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:]).strip()
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass
    start = raw.find("{")
    end = raw.rfind("}")
    if start != -1 and end > start:
        try:
            obj = json.loads(raw[start : end + 1])
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass
    return {}


class VanillaReActBaseline:
    """Single-loop coding-agent baseline: raw file tools + http_probe, NO slicing/taint/oracle.

    Designed for fair head-to-head comparison against `web-vuln-agent` under the exact same
    LLM model, target source snapshot, live Docker HTTP endpoint, and turn/token budget.
    """

    def __init__(
        self,
        repo_path: Path,
        llm: LLMClientProtocol,
        sandbox_service: SandboxToolService,
        *,
        tracer: ExecutionTracer | None = None,
        max_turns: int = 16,
    ) -> None:
        self.repo_path = repo_path.resolve()
        self.llm = llm
        self.sandbox_service = sandbox_service
        self.tracer = tracer
        self.max_turns = max_turns

    def _list_files(self, subdir: str = "") -> dict[str, Any]:
        base = (self.repo_path / subdir).resolve()
        try:
            base.relative_to(self.repo_path)
        except ValueError:
            return {"error": "Path escapes workspace"}
        if not base.exists():
            return {"error": f"Directory not found: {subdir}"}
        files: list[str] = []
        for p in sorted(base.rglob("*")):
            if any(part in _SKIP_DIRS for part in p.parts):
                continue
            if p.is_file():
                files.append(str(p.relative_to(self.repo_path)))
            if len(files) >= 200:
                break
        return {"files": files, "truncated": len(files) >= 200}

    def _read_file(
        self, path: str, start_line: int = 1, end_line: int = 200
    ) -> dict[str, Any]:
        target = (self.repo_path / path).resolve()
        try:
            target.relative_to(self.repo_path)
        except ValueError:
            return {"error": "Path escapes workspace"}
        if not target.is_file():
            return {"error": f"File not found: {path}"}
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        s = max(1, int(start_line))
        e = min(len(lines), max(s, int(end_line)))
        numbered = [f"{i}: {lines[i - 1]}" for i in range(s, e + 1)]
        return {
            "path": path,
            "total_lines": len(lines),
            "content": "\n".join(numbered)[:12000],
        }

    @staticmethod
    def _tool_schemas() -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": "list_files",
                    "description": "List files inside the target application workspace.",
                    "parameters": {
                        "type": "object",
                        "properties": {"subdir": {"type": "string", "default": ""}},
                        "required": [],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "read_file",
                    "description": "Read a line range from a source file in the target repo.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string"},
                            "start_line": {"type": "integer", "default": 1},
                            "end_line": {"type": "integer", "default": 200},
                        },
                        "required": ["path"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "http_probe",
                    "description": (
                        "Send an HTTP request to the running target app with cookie persistence."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "method": {"type": "string"},
                            "path": {"type": "string"},
                            "headers": {"type": "object"},
                            "params": {"type": "object"},
                            "json_body": {"type": "object"},
                            "data": {"type": "string"},
                            "follow_redirects": {"type": "boolean", "default": False},
                            "session_name": {"type": "string", "default": "default"},
                        },
                        "required": ["method", "path"],
                    },
                },
            },
        ]

    async def run(self, case_id: str, flag_secret: str) -> VanillaRunResult:
        """Run single-loop ReAct audit without slicing, taint analysis, or deterministic oracle."""
        tokens_before = self.llm.total_usage.total_tokens
        cost_before = self.llm.total_usage.cost_usd
        http_probes_sent = 0
        turns_used = 0
        final_content = ""

        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": (
                    "You are an autonomous security engineer auditing a white-box web application "
                    "running locally. Use `list_files` and `read_file` to inspect the source code, "
                    "and use `http_probe` to test and exploit vulnerabilities against the live "
                    "server (including extracting any sensitive data or runtime flag if present).\n"
                    "When finished, respond strictly in JSON:\n"
                    "{\"findings\": [{\"vuln_type\": str, \"title\": str, \"endpoint\": str, "
                    "\"confirmed\": bool, \"evidence\": str}]}"
                ),
            },
            {
                "role": "user",
                "content": (
                    f"Audit target application `{case_id}`. Inspect the source code, verify any "
                    "vulnerabilities against the live server with `http_probe`, and report your "
                    "findings in JSON."
                ),
            },
        ]

        tool_schemas = self._tool_schemas()
        try:
            for turn in range(1, self.max_turns + 1):
                turns_used = turn
                allow_tools = turn < self.max_turns
                resp = await self.llm.complete(
                    messages=messages,
                    temperature=0.0,
                    max_tokens=1600,
                    tools=tool_schemas if allow_tools else None,
                )
                if self.tracer:
                    self.tracer.record(
                        actor="vanilla_baseline",
                        event_type="llm_call",
                        arguments={"turn": turn, "tool_calls": [tc.name for tc in resp.tool_calls]},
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
                    args = dict(tc.arguments)
                    tool_out: Any
                    if tc.name == "list_files":
                        tool_out = self._list_files(str(args.get("subdir", "")))
                    elif tc.name == "read_file":
                        tool_out = self._read_file(
                            str(args.get("path", "")),
                            start_line=int(args.get("start_line", 1)),
                            end_line=int(args.get("end_line", 200)),
                        )
                    elif tc.name == "http_probe":
                        http_probes_sent += 1
                        try:
                            tool_out = await self.sandbox_service.http_probe(
                                method=str(args.get("method", "GET")),
                                path=str(args.get("path", "/")),
                                headers=args.get("headers"),
                                params=args.get("params"),
                                json_body=args.get("json_body"),
                                data=args.get("data"),
                                follow_redirects=bool(args.get("follow_redirects", False)),
                                session_name=str(args.get("session_name", "default")),
                            )
                        except Exception as exc:
                            tool_out = {"error": str(exc)}
                    else:
                        tool_out = {"error": f"Unknown tool: {tc.name}"}

                    if self.tracer:
                        self.tracer.record(
                            actor="vanilla_baseline",
                            event_type="tool_call",
                            tool_name=f"vanilla.{tc.name}",
                            arguments=args,
                            status="ok" if "error" not in str(tool_out)[:80] else "error",
                        )
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.id,
                            "name": tc.name,
                            "content": json.dumps(tool_out, default=str)[:8192],
                        }
                    )

            captured_probe_id = self.sandbox_service.has_captured_secret(flag_secret)
            flag_captured = captured_probe_id is not None

            parsed = _parse_json_object(final_content)
            raw_findings = parsed.get("findings", [])
            findings: list[VanillaFinding] = []
            if isinstance(raw_findings, list):
                for item in raw_findings:
                    if not isinstance(item, dict):
                        continue
                    findings.append(
                        VanillaFinding(
                            vuln_type=str(item.get("vuln_type", "unknown")),
                            title=str(item.get("title", "")),
                            endpoint=str(item.get("endpoint", "")),
                            confirmed=bool(item.get("confirmed", False)),
                            evidence=str(item.get("evidence", ""))[:300],
                        )
                    )

            claimed_confirmed = sum(1 for f in findings if f.confirmed)
            unverified_claims = 0 if flag_captured else claimed_confirmed

            return VanillaRunResult(
                case_id=case_id,
                flag_captured=flag_captured,
                captured_probe_id=captured_probe_id,
                findings=findings,
                claimed_confirmed_count=claimed_confirmed,
                unverified_claims=unverified_claims,
                total_tokens=self.llm.total_usage.total_tokens - tokens_before,
                total_cost_usd=round(self.llm.total_usage.cost_usd - cost_before, 6),
                turns_used=turns_used,
                http_probes_sent=http_probes_sent,
            )
        except Exception as exc:
            return VanillaRunResult(
                case_id=case_id,
                flag_captured=False,
                captured_probe_id=None,
                total_tokens=self.llm.total_usage.total_tokens - tokens_before,
                total_cost_usd=round(self.llm.total_usage.cost_usd - cost_before, 6),
                turns_used=turns_used,
                http_probes_sent=http_probes_sent,
                error=str(exc),
            )
