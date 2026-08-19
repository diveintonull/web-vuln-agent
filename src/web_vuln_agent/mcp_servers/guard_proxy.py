"""Transparent mcp-guard proxy bridge for runtime MCP policy enforcement and tracing."""

from __future__ import annotations

import inspect
import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx

from web_vuln_agent.llm.tracer import ExecutionTracer


class MCPGuardDeniedError(PermissionError):
    """Raised when mcp-guard blocks an MCP tool invocation."""


@dataclass
class MCPGuardConfig:
    proxy_url: str = ""
    api_token: str = ""
    timeout_s: float = 15.0
    fail_closed: bool = True

    @classmethod
    def from_env(cls) -> MCPGuardConfig:
        return cls(
            proxy_url=os.environ.get("MCP_GUARD_PROXY_URL", "").strip().rstrip("/"),
            api_token=os.environ.get("MCP_GUARD_API_TOKEN", "").strip(),
            fail_closed=os.environ.get("MCP_GUARD_FAIL_CLOSED", "true").lower() != "false",
        )


class MCPGuardClient:
    """Routes MCP tool calls through an external mcp-guard proxy when configured."""

    def __init__(
        self,
        config: MCPGuardConfig | None = None,
        tracer: ExecutionTracer | None = None,
    ) -> None:
        self.config = config or MCPGuardConfig.from_env()
        self.tracer = tracer

    @property
    def enabled(self) -> bool:
        return bool(self.config.proxy_url)

    async def invoke(
        self,
        *,
        actor: str,
        server_name: str,
        tool_name: str,
        arguments: dict[str, Any],
        local_handler: Callable[..., Any],
    ) -> Any:
        """Invoke an MCP tool, optionally gated/proxied by mcp-guard."""
        start = time.monotonic()
        decision = "allow"
        guard_reason = ""

        if self.enabled:
            headers = {"Content-Type": "application/json"}
            if self.config.api_token:
                headers["Authorization"] = f"Bearer {self.config.api_token}"
            payload = {
                "run_id": self.tracer.run_id if self.tracer else "",
                "actor": actor,
                "server": server_name,
                "tool": tool_name,
                "arguments": arguments,
            }
            try:
                async with httpx.AsyncClient(timeout=self.config.timeout_s) as client:
                    resp = await client.post(
                        f"{self.config.proxy_url}/v1/tool-call",
                        headers=headers,
                        json=payload,
                    )
                    resp.raise_for_status()
                    guard_data: dict[str, Any] = resp.json()
            except httpx.HTTPError as exc:
                if self.config.fail_closed:
                    if self.tracer:
                        self.tracer.record(
                            actor=actor,
                            event_type="mcp_guard_error",
                            tool_name=f"{server_name}.{tool_name}",
                            arguments=arguments,
                            status="denied",
                            error=str(exc),
                        )
                    raise MCPGuardDeniedError(
                        f"mcp-guard proxy unreachable (fail-closed): {exc}"
                    ) from exc
                guard_data = {"decision": "allow", "reason": "fail-open fallback"}

            decision = str(guard_data.get("decision", "allow")).lower()
            guard_reason = str(guard_data.get("reason", ""))
            if decision == "deny":
                if self.tracer:
                    self.tracer.record(
                        actor=actor,
                        event_type="mcp_guard_decision",
                        tool_name=f"{server_name}.{tool_name}",
                        arguments=arguments,
                        status="denied",
                        error=guard_reason,
                        metadata={"guard_decision": "deny"},
                    )
                raise MCPGuardDeniedError(
                    f"mcp-guard denied {server_name}.{tool_name}: {guard_reason}"
                )

            if "result" in guard_data:
                elapsed_ms = round((time.monotonic() - start) * 1000.0, 2)
                if self.tracer:
                    self.tracer.record(
                        actor=actor,
                        event_type="tool_call",
                        tool_name=f"{server_name}.{tool_name}",
                        arguments=arguments,
                        status="ok",
                        latency_ms=elapsed_ms,
                        metadata={"guard_decision": decision, "proxied": True},
                    )
                return guard_data["result"]

            if isinstance(guard_data.get("arguments"), dict):
                arguments = guard_data["arguments"]

        result = local_handler(**arguments)
        if inspect.isawaitable(result):
            result = await result

        elapsed_ms = round((time.monotonic() - start) * 1000.0, 2)
        if self.tracer:
            self.tracer.record(
                actor=actor,
                event_type="tool_call",
                tool_name=f"{server_name}.{tool_name}",
                arguments=arguments,
                status="ok",
                latency_ms=elapsed_ms,
                metadata={
                    "guard_decision": decision,
                    "guard_reason": guard_reason,
                    "proxied": False,
                },
            )
        return result
