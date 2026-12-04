"""Runtime MCP policy enforcement (default-on local Fail-Closed engine + remote mcp-guard)."""

from __future__ import annotations

import inspect
import os
import shlex
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

import httpx

from web_vuln_agent.llm.tracer import ExecutionTracer


class MCPGuardDeniedError(PermissionError):
    """Raised when local policy or remote mcp-guard blocks an MCP tool invocation."""


_FORBIDDEN_ORACLE_ARGS = frozenset(
    {
        "status_code",
        "body",
        "baseline_body",
        "elapsed_ms",
        "baseline_ms",
        "victim_canary",
        "attacker_canary",
        "canary_markers",
        "canary_secret",
        "trusted_context",
        "oracle_context",
        "flag_secret",
    }
)

_ALLOWED_TEST_BINARIES = frozenset({"pytest", "go", "npm", "python", "python3"})
_FORBIDDEN_SHELL_TOKENS = (";", "&&", "||", "|", "`", "$(", ">", "<", "\n", "\r")

_ACTOR_TOOL_ACL: dict[str, frozenset[str]] = {
    "static_audit": frozenset(
        {
            "code_server.list_routes",
            "code_server.get_slice",
            "code_server.read_symbol",
            "code_server.list_files",
            "code_server.read_file",
        }
    ),
    "exploit_verifier": frozenset(
        {
            "sandbox_server.http_probe",
            "sandbox_server.start_oob_listener",
            "sandbox_server.get_ssti_challenge",
            "sandbox_server.check_oracle",
            "code_server.list_routes",
            "code_server.read_symbol",
            "code_server.list_files",
            "code_server.read_file",
        }
    ),
    "patch_agent": frozenset(
        {
            "code_server.list_routes",
            "code_server.get_slice",
            "code_server.read_symbol",
            "code_server.list_files",
            "code_server.read_file",
            "patch_server.apply_patch",
            "patch_server.revert_patch",
            "patch_server.run_tests",
            "patch_server.rerun_poc",
            "sandbox_server.restart_app",
        }
    ),
}

_PRIVILEGED_ACTORS = frozenset({"orchestrator", "cli", "manifest_runner", "test"})


@dataclass(frozen=True)
class PolicyDecision:
    decision: str  # "allow" | "deny"
    reason: str
    source: str = "local_policy"


class LocalPolicyEngine:
    """Default-on Fail-Closed policy engine enforcing least-privilege ACLs and argument guards."""

    def __init__(self, *, max_patch_lines: int = 120) -> None:
        self.max_patch_lines = max_patch_lines

    def evaluate(
        self,
        *,
        actor: str,
        server_name: str,
        tool_name: str,
        arguments: dict[str, Any],
        allowed_arg_keys: frozenset[str] | None = None,
    ) -> PolicyDecision:
        qualified = f"{server_name}.{tool_name}"

        # 1. Fail-closed actor -> tool least-privilege ACL
        if actor not in _PRIVILEGED_ACTORS:
            allowed = _ACTOR_TOOL_ACL.get(actor)
            if allowed is None:
                return PolicyDecision(
                    decision="deny",
                    reason=f"unknown actor '{actor}' blocked (fail-closed ACL)",
                )
            if qualified not in allowed:
                return PolicyDecision(
                    decision="deny",
                    reason=f"actor '{actor}' is not permitted to invoke '{qualified}'",
                )

        # 1b. Strict schema parameter whitelist (blocks undeclared/smuggled kwargs)
        if allowed_arg_keys is not None:
            unknown_keys = sorted(set(arguments.keys()) - allowed_arg_keys)
            if unknown_keys:
                return PolicyDecision(
                    decision="deny",
                    reason=(
                        f"unexpected parameter(s) rejected by schema whitelist for '{qualified}': "
                        f"{', '.join(unknown_keys)}"
                    ),
                )

        # 2. Anti-forgery gate on check_oracle (blocks LLM-fabricated evidence fields)
        if tool_name == "check_oracle":
            forged_keys = sorted(set(arguments.keys()) & _FORBIDDEN_ORACLE_ARGS)
            if forged_keys:
                return PolicyDecision(
                    decision="deny",
                    reason=(
                        f"oracle anti-forgery policy blocked untrusted keys: "
                        f"{', '.join(forged_keys)}"
                    ),
                )

        # 3. Restrict http_probe strictly to relative sandbox paths
        if tool_name == "http_probe":
            path = str(arguments.get("path", ""))
            lower = path.strip().lower()
            if any(
                lower.startswith(prefix)
                for prefix in ("http://", "https://", "file://", "ftp://", "gopher://", "//")
            ):
                return PolicyDecision(
                    decision="deny",
                    reason=f"http_probe path '{path}' must be relative to active sandbox host",
                )
            if "\r" in path or "\n" in path:
                return PolicyDecision(
                    decision="deny",
                    reason="http_probe path contains CRLF control characters",
                )

        # 3b. Read-only code_server.read_file path boundary & secret file guard
        if tool_name == "read_file":
            file_path = str(arguments.get("file_path", "")).strip()
            normalized = file_path.replace("\\", "/")
            posix = PurePosixPath(normalized)
            if (
                not normalized
                or normalized.startswith("/")
                or ".." in posix.parts
                or ".git" in posix.parts
                or posix.name == ".env"
                or posix.name.startswith(".env.")
            ):
                return PolicyDecision(
                    decision="deny",
                    reason=(
                        f"path traversal or protected file blocked in read_file: '{file_path}'"
                    ),
                )

        # 4. Patch path boundary & diff-size guard
        if tool_name == "apply_patch":
            file_path = str(arguments.get("file_path", "")).strip()
            normalized = file_path.replace("\\", "/")
            posix = PurePosixPath(normalized)
            if (
                not normalized
                or normalized.startswith("/")
                or ".." in posix.parts
                or ".git" in posix.parts
                or posix.name == ".env"
            ):
                return PolicyDecision(
                    decision="deny",
                    reason=(
                        f"path traversal or protected file blocked in apply_patch: '{file_path}'"
                    ),
                )
            new_text = str(arguments.get("new_text", ""))
            if len(new_text.splitlines()) > self.max_patch_lines:
                return PolicyDecision(
                    decision="deny",
                    reason=(
                        f"apply_patch exceeds max_patch_lines ({self.max_patch_lines}) "
                        "to enforce minimal targeted patches"
                    ),
                )

        # 5. Restrict run_tests commands to safe test runner binaries without shell chaining
        if tool_name == "run_tests":
            command = str(arguments.get("command", "")).strip()
            if command:
                if any(tok in command for tok in _FORBIDDEN_SHELL_TOKENS):
                    return PolicyDecision(
                        decision="deny",
                        reason="run_tests command contains forbidden shell metacharacters",
                    )
                try:
                    parts = shlex.split(command)
                except ValueError as exc:
                    return PolicyDecision(
                        decision="deny",
                        reason=f"run_tests command could not be parsed safely: {exc}",
                    )
                if parts:
                    binary = PurePosixPath(parts[0]).name
                    if binary not in _ALLOWED_TEST_BINARIES:
                        return PolicyDecision(
                            decision="deny",
                            reason=(
                                f"run_tests executable '{binary}' is not an allowed test runner"
                            ),
                        )
                    if binary in ("python", "python3") and (
                        len(parts) < 3 or parts[1] != "-m" or parts[2] not in ("pytest", "unittest")
                    ):
                        return PolicyDecision(
                            decision="deny",
                            reason=(
                                "run_tests python invocation is restricted to "
                                "'-m pytest' or '-m unittest'"
                            ),
                        )
                    if binary == "go" and (len(parts) < 2 or parts[1] != "test"):
                        return PolicyDecision(
                            decision="deny",
                            reason="run_tests go invocation is restricted to 'go test'",
                        )
                    if binary == "npm" and (len(parts) < 2 or parts[1] != "test"):
                        return PolicyDecision(
                            decision="deny",
                            reason="run_tests npm invocation is restricted to 'npm test'",
                        )

        return PolicyDecision(decision="allow", reason="local policy ok")


@dataclass
class MCPGuardConfig:
    proxy_url: str = ""
    api_token: str = ""
    timeout_s: float = 15.0
    fail_closed: bool = True
    local_policy_enabled: bool = True
    max_patch_lines: int = 120

    @classmethod
    def from_env(cls) -> MCPGuardConfig:
        return cls(
            proxy_url=os.environ.get("MCP_GUARD_PROXY_URL", "").strip().rstrip("/"),
            api_token=os.environ.get("MCP_GUARD_API_TOKEN", "").strip(),
            fail_closed=os.environ.get("MCP_GUARD_FAIL_CLOSED", "true").lower() != "false",
            local_policy_enabled=os.environ.get("MCP_GUARD_LOCAL_POLICY", "true").lower()
            != "false",
        )


class MCPGuardClient:
    """Enforces built-in default-on local Fail-Closed policies + optional remote mcp-guard proxy."""

    def __init__(
        self,
        config: MCPGuardConfig | None = None,
        tracer: ExecutionTracer | None = None,
        local_policy: LocalPolicyEngine | None = None,
    ) -> None:
        self.config = config or MCPGuardConfig.from_env()
        self.tracer = tracer
        self.local_policy = local_policy or LocalPolicyEngine(
            max_patch_lines=self.config.max_patch_lines
        )

    @property
    def remote_proxy_enabled(self) -> bool:
        return bool(self.config.proxy_url)

    @property
    def enabled(self) -> bool:
        return self.config.local_policy_enabled or self.remote_proxy_enabled

    async def invoke(
        self,
        *,
        actor: str,
        server_name: str,
        tool_name: str,
        arguments: dict[str, Any],
        local_handler: Callable[..., Any],
        allowed_arg_keys: frozenset[str] | None = None,
    ) -> Any:
        """Invoke an MCP tool gated by remote mcp-guard (if configured) and local policy."""
        start = time.monotonic()
        decision = "allow"
        guard_reason = "policy ok"
        policy_source = "local_policy"
        proxied_result: Any = None
        has_proxied_result = False

        # 1. External mcp-guard proxy (when MCP_GUARD_PROXY_URL is configured)
        if self.remote_proxy_enabled:
            policy_source = "remote_proxy"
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
                            metadata={"guard_decision": "deny", "policy_source": "remote_proxy"},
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
                        metadata={"guard_decision": "deny", "policy_source": "remote_proxy"},
                    )
                raise MCPGuardDeniedError(
                    f"mcp-guard denied {server_name}.{tool_name}: {guard_reason}"
                )

            if isinstance(guard_data.get("arguments"), dict):
                arguments = guard_data["arguments"]
            if "result" in guard_data:
                proxied_result = guard_data["result"]
                has_proxied_result = True

        # 2. Built-in default-on Fail-Closed local policy (always enforces least-privilege + safety)
        if self.config.local_policy_enabled:
            local_decision = self.local_policy.evaluate(
                actor=actor,
                server_name=server_name,
                tool_name=tool_name,
                arguments=arguments,
                allowed_arg_keys=allowed_arg_keys,
            )
            if local_decision.decision == "deny":
                if self.tracer:
                    self.tracer.record(
                        actor=actor,
                        event_type="mcp_guard_decision",
                        tool_name=f"{server_name}.{tool_name}",
                        arguments=arguments,
                        status="denied",
                        error=local_decision.reason,
                        metadata={"guard_decision": "deny", "policy_source": "local_policy"},
                    )
                raise MCPGuardDeniedError(
                    f"mcp-guard local policy denied {server_name}.{tool_name}: "
                    f"{local_decision.reason}"
                )
            if not self.remote_proxy_enabled:
                decision = local_decision.decision
                guard_reason = local_decision.reason
                policy_source = local_decision.source

        if has_proxied_result:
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
                        "policy_source": policy_source,
                        "proxied": True,
                    },
                )
            return proxied_result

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
                    "policy_source": policy_source,
                    "proxied": False,
                },
            )
        return result
