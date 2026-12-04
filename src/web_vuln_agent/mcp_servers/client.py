"""Live MCP stdio client and guarded unified tool router for agent tool execution."""

from __future__ import annotations

import json
import sys
from collections.abc import AsyncIterator, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from web_vuln_agent.mcp_servers.code_server import CodeToolService
from web_vuln_agent.mcp_servers.guard_proxy import MCPGuardClient
from web_vuln_agent.mcp_servers.patch_server import PatchToolService
from web_vuln_agent.mcp_servers.sandbox_server import SandboxToolService


@dataclass
class ToolDefinition:
    name: str
    server_name: str
    description: str
    parameters: dict[str, Any]
    local_handler: Callable[..., Any] | None = None

    def to_openai_tool(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


class MCPStdioClient:
    """Async MCP client communicating with an MCP server subprocess over stdio JSON-RPC."""

    def __init__(
        self,
        command: str,
        args: list[str],
        env: dict[str, str] | None = None,
    ) -> None:
        self._params = StdioServerParameters(command=command, args=args, env=env)
        self._stack: AsyncExitStack | None = None
        self._session: ClientSession | None = None

    @classmethod
    def for_python_module(cls, module: str, *module_args: str) -> MCPStdioClient:
        return cls(command=sys.executable, args=["-m", module, *module_args])

    async def connect(self) -> None:
        self._stack = AsyncExitStack()
        read_stream, write_stream = await self._stack.enter_async_context(
            stdio_client(self._params)
        )
        self._session = await self._stack.enter_async_context(
            ClientSession(read_stream, write_stream)
        )
        await self._session.initialize()

    async def close(self) -> None:
        if self._stack is not None:
            await self._stack.aclose()
            self._stack = None
            self._session = None

    @asynccontextmanager
    async def session(self) -> AsyncIterator[MCPStdioClient]:
        await self.connect()
        try:
            yield self
        finally:
            await self.close()

    async def list_tools(self) -> list[dict[str, Any]]:
        if self._session is None:
            raise RuntimeError("MCPStdioClient is not connected.")
        res = await self._session.list_tools()
        return [
            {
                "name": t.name,
                "description": t.description or "",
                "input_schema": getattr(t, "input_schema", None)
                or getattr(t, "inputSchema", {}),
            }
            for t in res.tools
        ]

    async def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> Any:
        if self._session is None:
            raise RuntimeError("MCPStdioClient is not connected.")
        res = await self._session.call_tool(tool_name, arguments=arguments)
        structured = getattr(res, "structured_content", None) or getattr(
            res, "structuredContent", None
        )
        if structured is not None:
            if isinstance(structured, dict) and list(structured.keys()) == ["result"]:
                return structured["result"]
            return structured
        texts: list[str] = []
        for item in res.content:
            text_val = getattr(item, "text", None)
            if text_val is not None:
                texts.append(str(text_val))
        joined = "\n".join(texts).strip()
        if not joined:
            return {}
        try:
            return json.loads(joined)
        except json.JSONDecodeError:
            return {"text": joined}


class MCPToolRouter:
    """Unified tool registry dispatching calls through MCPGuardClient to MCP or local services."""

    def __init__(
        self,
        *,
        code_service: CodeToolService | None = None,
        sandbox_service: SandboxToolService | None = None,
        patch_service: PatchToolService | None = None,
        guard_client: MCPGuardClient | None = None,
        stdio_clients: dict[str, MCPStdioClient] | None = None,
    ) -> None:
        self.code_service = code_service
        self.sandbox_service = sandbox_service
        self.patch_service = patch_service
        self.guard_client = guard_client or MCPGuardClient()
        self.stdio_clients = stdio_clients or {}
        self.tools: dict[str, ToolDefinition] = {}
        self._register_builtin_tools()

    def _register_builtin_tools(self) -> None:
        if self.code_service is not None or "code_server" in self.stdio_clients:
            cs = self.code_service
            self.tools["list_routes"] = ToolDefinition(
                name="list_routes",
                server_name="code_server",
                description="List all HTTP routes ordered by heuristic vulnerability risk.",
                parameters={"type": "object", "properties": {}, "required": []},
                local_handler=cs.list_routes if cs else None,
            )
            self.tools["get_slice"] = ToolDefinition(
                name="get_slice",
                server_name="code_server",
                description="Fetch a token-budgeted Route -> Service -> Sink code slice.",
                parameters={
                    "type": "object",
                    "properties": {
                        "route_path": {"type": "string"},
                        "method": {"type": "string", "default": "GET"},
                        "max_depth": {"type": "integer", "default": 3},
                        "max_tokens": {"type": "integer", "default": 6000},
                    },
                    "required": ["route_path"],
                },
                local_handler=cs.get_slice if cs else None,
            )
            self.tools["read_symbol"] = ToolDefinition(
                name="read_symbol",
                server_name="code_server",
                description="Read full source code of an indexed function, method, or middleware.",
                parameters={
                    "type": "object",
                    "properties": {"symbol_name": {"type": "string"}},
                    "required": ["symbol_name"],
                },
                local_handler=cs.read_symbol if cs else None,
            )
            self.tools["list_files"] = ToolDefinition(
                name="list_files",
                server_name="code_server",
                description=(
                    "List non-binary repository files (templates, Dockerfiles, configs, scripts)."
                ),
                parameters={
                    "type": "object",
                    "properties": {"max_files": {"type": "integer", "default": 80}},
                    "required": [],
                },
                local_handler=cs.list_files if cs else None,
            )
            self.tools["read_file"] = ToolDefinition(
                name="read_file",
                server_name="code_server",
                description=(
                    "Read a bounded line range from a repository file (e.g. HTML templates, "
                    "Dockerfile, startup scripts, module configs)."
                ),
                parameters={
                    "type": "object",
                    "properties": {
                        "file_path": {"type": "string"},
                        "start_line": {"type": "integer", "default": 1},
                        "end_line": {"type": "integer", "default": 150},
                    },
                    "required": ["file_path"],
                },
                local_handler=cs.read_file if cs else None,
            )

        if self.sandbox_service is not None or "sandbox_server" in self.stdio_clients:
            ss = self.sandbox_service
            self.tools["start_oob_listener"] = ToolDefinition(
                name="start_oob_listener",
                server_name="sandbox_server",
                description="Start a local OOB HTTP callback listener for SSRF verification.",
                parameters={"type": "object", "properties": {}, "required": []},
                local_handler=ss.start_oob_listener if ss else None,
            )
            self.tools["get_ssti_challenge"] = ToolDefinition(
                name="get_ssti_challenge",
                server_name="sandbox_server",
                description=(
                    "Fetch the server-generated high-entropy arithmetic operands (>=6-digit "
                    "product) required for deterministic SSTI verification."
                ),
                parameters={"type": "object", "properties": {}, "required": []},
                local_handler=ss.get_ssti_challenge if ss else None,
            )
            self.tools["http_probe"] = ToolDefinition(
                name="http_probe",
                server_name="sandbox_server",
                description=(
                    "Send an HTTP request to the sandboxed target app with per-session cookie jar."
                ),
                parameters={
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
                local_handler=ss.http_probe if ss else None,
            )
            self.tools["check_oracle"] = ToolDefinition(
                name="check_oracle",
                server_name="sandbox_server",
                description=(
                    "Evaluate deterministic vulnerability oracle against a server-recorded "
                    "http_probe ID (never pass raw response bodies or status codes)."
                ),
                parameters={
                    "type": "object",
                    "properties": {
                        "vuln_type": {"type": "string"},
                        "probe_id": {
                            "type": "string",
                            "description": "probe_id returned by a prior http_probe call.",
                        },
                        "baseline_probe_id": {
                            "type": "string",
                            "description": "Optional probe_id of a benign baseline http_probe.",
                        },
                        "victim_probe_id": {
                            "type": "string",
                            "description": "Optional probe_id from a distinct victim session.",
                        },
                        "expected_token": {"type": "string"},
                        "raw_expr": {"type": "string"},
                        "evaluated_marker": {"type": "string"},
                        "leaked_marker": {"type": "string"},
                    },
                    "required": ["vuln_type", "probe_id"],
                },
                local_handler=ss.check_oracle if ss else None,
            )

        if self.patch_service is not None or "patch_server" in self.stdio_clients:
            ps = self.patch_service
            self.tools["apply_patch"] = ToolDefinition(
                name="apply_patch",
                server_name="patch_server",
                description="Apply a minimal targeted code replacement within the target repo.",
                parameters={
                    "type": "object",
                    "properties": {
                        "file_path": {"type": "string"},
                        "old_text": {"type": "string"},
                        "new_text": {"type": "string"},
                    },
                    "required": ["file_path", "old_text", "new_text"],
                },
                local_handler=ps.apply_patch if ps else None,
            )
            self.tools["revert_patch"] = ToolDefinition(
                name="revert_patch",
                server_name="patch_server",
                description="Revert all patched files back to original state.",
                parameters={"type": "object", "properties": {}, "required": []},
                local_handler=ps.revert_patch if ps else None,
            )
            self.tools["rerun_poc"] = ToolDefinition(
                name="rerun_poc",
                server_name="patch_server",
                description="Replay the confirmed PoC and verify the patch blocks exploitation.",
                parameters={
                    "type": "object",
                    "properties": {
                        "poc_requests": {"type": "array", "items": {"type": "object"}},
                        "vuln_type": {"type": "string"},
                        "oracle_kwargs": {"type": "object"},
                    },
                    "required": ["poc_requests", "vuln_type"],
                },
                local_handler=ps.rerun_poc if ps else None,
            )
            self.tools["run_tests"] = ToolDefinition(
                name="run_tests",
                server_name="patch_server",
                description="Run repository unit tests and/or functional HTTP smoke checks.",
                parameters={
                    "type": "object",
                    "properties": {
                        "command": {"type": "string"},
                        "smoke_requests": {"type": "array", "items": {"type": "object"}},
                    },
                },
                local_handler=ps.run_tests if ps else None,
            )

    def openai_schemas(self, allowed_names: list[str] | None = None) -> list[dict[str, Any]]:
        """Return OpenAI-compatible tool definitions filtered to allowed_names."""
        names = allowed_names if allowed_names is not None else list(self.tools)
        return [self.tools[n].to_openai_tool() for n in names if n in self.tools]

    async def execute(
        self,
        *,
        actor: str,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> Any:
        """Execute a tool via MCPGuardClient -> live MCPStdioClient or local service."""
        defn = self.tools.get(tool_name)
        if defn is None:
            return {"error": f"Unknown tool: {tool_name}"}

        stdio_client_inst = self.stdio_clients.get(defn.server_name)
        if stdio_client_inst is not None:

            async def _remote_call(**kwargs: Any) -> Any:
                return await stdio_client_inst.call_tool(tool_name, kwargs)

            handler: Callable[..., Any] = _remote_call
        elif defn.local_handler is not None:
            handler = defn.local_handler
        else:
            return {"error": f"No backend bound for tool: {tool_name}"}

        allowed_arg_keys = frozenset((defn.parameters.get("properties") or {}).keys())
        return await self.guard_client.invoke(
            actor=actor,
            server_name=defn.server_name,
            tool_name=tool_name,
            arguments=arguments,
            local_handler=handler,
            allowed_arg_keys=allowed_arg_keys,
        )


@asynccontextmanager
async def connect_code_stdio_server(repo_path: Path) -> AsyncIterator[MCPStdioClient]:
    """Convenience helper to spawn and connect to code_server over live MCP stdio."""
    client = MCPStdioClient.for_python_module(
        "web_vuln_agent.mcp_servers.code_server", str(repo_path.resolve())
    )
    async with client.session() as connected:
        yield connected
