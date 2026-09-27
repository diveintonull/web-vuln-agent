"""MCP Server exposing isolated sandbox lifecycle, HTTP probing, and Oracle checks."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import httpx
from mcp.server import MCPServer

from web_vuln_agent.models import VulnType
from web_vuln_agent.sandbox.docker_runner import (
    DockerSandboxRunner,
    SandboxConfig,
    SandboxSession,
)
from web_vuln_agent.sandbox.oracle import DeterministicOracle, LocalOOBListener


class SandboxToolService:
    """Core logic backing the sandbox_server MCP tools."""

    def __init__(
        self,
        runner: DockerSandboxRunner | None = None,
        oracle: DeterministicOracle | None = None,
        base_url_override: str | None = None,
    ) -> None:
        self.runner = runner or DockerSandboxRunner(SandboxConfig())
        self.oracle = oracle or DeterministicOracle()
        self.session: SandboxSession | None = None
        self.base_url_override = base_url_override
        self.oob_listener: LocalOOBListener | None = None
        self._cookie_jars: dict[str, httpx.Cookies] = {}

    @property
    def active_base_url(self) -> str:
        if self.base_url_override:
            return self.base_url_override.rstrip("/")
        if self.session is not None:
            return self.session.base_url.rstrip("/")
        raise RuntimeError("No active sandbox session. Call start_app first.")

    async def start_app(self, repo_path: str, dockerfile: str = "Dockerfile") -> dict[str, Any]:
        """Build and start the target web application in an isolated Docker sandbox."""
        if self.session is not None:
            await self.stop_app()
        self.session = await self.runner.start(Path(repo_path), dockerfile=dockerfile)
        return {
            "session_id": self.session.session_id,
            "base_url": self.session.base_url,
            "canary_secret_path": self.runner.config.canary_secret_path,
            "status": "running",
        }

    async def stop_app(self) -> dict[str, Any]:
        """Stop and remove the active sandbox container and OOB listener."""
        self._cookie_jars.clear()
        if self.oob_listener is not None:
            await self.oob_listener.stop()
            self.oob_listener = None
        if self.session is not None:
            sid = self.session.session_id
            await self.runner.stop(self.session)
            self.session = None
            return {"stopped": True, "session_id": sid}
        return {"stopped": False, "reason": "no active session"}

    async def restart_app(self) -> dict[str, Any]:
        """Rebuild and restart the active Docker sandbox container after applying a patch."""
        self._cookie_jars.clear()
        if self.oob_listener is not None:
            self.oob_listener.events.clear()
        if self.session is None:
            return {"restarted": False, "reason": "no managed container session"}
        self.session = await self.runner.rebuild_and_restart(self.session)
        return {
            "restarted": True,
            "session_id": self.session.session_id,
            "base_url": self.session.base_url,
        }

    async def start_oob_listener(self, host: str = "") -> dict[str, Any]:
        """Start a local OOB HTTP callback listener reachable from the target sandbox."""
        bind_host = host or (
            self.session.gateway_ip if self.session is not None else "127.0.0.1"
        )
        if self.oob_listener is None:
            self.oob_listener = LocalOOBListener(host=bind_host)
            await self.oob_listener.start()
        return {
            "base_url": self.oob_listener.base_url,
            "canary_prefix": self.oob_listener.canary_prefix,
        }

    async def http_probe(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        data: str | None = None,
        timeout_s: float = 10.0,
        follow_redirects: bool = False,
        session_name: str = "default",
    ) -> dict[str, Any]:
        """Send an HTTP request preserving per-session cookies and redirect history."""
        url = f"{self.active_base_url}/{path.lstrip('/')}"
        jar = self._cookie_jars.setdefault(session_name, httpx.Cookies())
        start = time.monotonic()
        async with httpx.AsyncClient(
            timeout=timeout_s,
            follow_redirects=follow_redirects,
            cookies=jar,
        ) as client:
            resp = await client.request(
                method=method.upper(),
                url=url,
                headers=headers,
                params=params,
                json=json_body,
                content=data.encode("utf-8") if data is not None else None,
            )
            jar.update(client.cookies)
        elapsed_ms = round((time.monotonic() - start) * 1000.0, 2)
        redirect_chain = [
            {
                "status_code": h.status_code,
                "url": str(h.url),
                "location": h.headers.get("location", ""),
            }
            for h in resp.history
        ]
        return {
            "url": str(resp.url),
            "status_code": resp.status_code,
            "headers": dict(resp.headers),
            "cookies": dict(jar.items()),
            "redirect_chain": redirect_chain,
            "body": resp.text[:16384],
            "elapsed_ms": elapsed_ms,
        }

    def check_oracle(
        self,
        vuln_type: str,
        status_code: int,
        body: str,
        victim_canary: str = "",
        attacker_canary: str = "",
        baseline_body: str = "",
        canary_markers: list[str] | None = None,
        expected_token: str = "",
        elapsed_ms: float = 0.0,
        baseline_ms: float = 0.0,
        raw_expr: str = "",
        evaluated_marker: str = "",
    ) -> dict[str, Any]:
        """Run deterministic anti-hallucination oracle on observed runtime evidence."""
        vt = VulnType(vuln_type.lower())
        canary_secret = self.session.canary_secret if self.session else ""
        result = self.oracle.verify(
            vt,
            status_code=status_code,
            body=body,
            victim_canary=victim_canary,
            attacker_canary=attacker_canary,
            baseline_body=baseline_body,
            canary_markers=canary_markers or [],
            expected_token=expected_token,
            oob_listener=self.oob_listener,
            canary_secret=canary_secret,
            elapsed_ms=elapsed_ms,
            baseline_ms=baseline_ms,
            raw_expr=raw_expr,
            evaluated_marker=evaluated_marker,
        )
        return result.model_dump()


def create_sandbox_mcp_server(service: SandboxToolService | None = None) -> MCPServer:
    """Create an MCPServer exposing sandbox management and HTTP verification tools."""
    svc = service or SandboxToolService()
    server = MCPServer(
        name="web-vuln-sandbox-server",
        instructions="Isolated Docker sandbox runner, HTTP prober, and deterministic oracle.",
    )

    @server.tool()
    async def start_app(repo_path: str, dockerfile: str = "Dockerfile") -> dict[str, Any]:
        """Build and start the target application inside a hardened Docker container."""
        return await svc.start_app(repo_path=repo_path, dockerfile=dockerfile)

    @server.tool()
    async def stop_app() -> dict[str, Any]:
        """Stop and clean up the active sandbox container and network."""
        return await svc.stop_app()

    @server.tool()
    async def start_oob_listener() -> dict[str, Any]:
        """Start a local OOB HTTP listener for SSRF verification."""
        return await svc.start_oob_listener()

    @server.tool()
    async def http_probe(
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        data: str | None = None,
        timeout_s: float = 10.0,
        follow_redirects: bool = False,
        session_name: str = "default",
    ) -> dict[str, Any]:
        """Execute an HTTP probe request against the sandboxed target app."""
        return await svc.http_probe(
            method=method,
            path=path,
            headers=headers,
            params=params,
            json_body=json_body,
            data=data,
            timeout_s=timeout_s,
            follow_redirects=follow_redirects,
            session_name=session_name,
        )

    @server.tool()
    def check_oracle(
        vuln_type: str,
        status_code: int,
        body: str,
        victim_canary: str = "",
        attacker_canary: str = "",
        baseline_body: str = "",
        canary_markers: list[str] | None = None,
        expected_token: str = "",
        elapsed_ms: float = 0.0,
        baseline_ms: float = 0.0,
        raw_expr: str = "",
        evaluated_marker: str = "",
    ) -> dict[str, Any]:
        """Verify whether observed response/OOB evidence deterministically confirms a bug."""
        return svc.check_oracle(
            vuln_type=vuln_type,
            status_code=status_code,
            body=body,
            victim_canary=victim_canary,
            attacker_canary=attacker_canary,
            baseline_body=baseline_body,
            canary_markers=canary_markers,
            expected_token=expected_token,
            elapsed_ms=elapsed_ms,
            baseline_ms=baseline_ms,
            raw_expr=raw_expr,
            evaluated_marker=evaluated_marker,
        )

    return server


if __name__ == "__main__":
    create_sandbox_mcp_server().run()
