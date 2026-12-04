"""MCP Server for applying minimal security patches and running dual regression checks."""

from __future__ import annotations

import asyncio
import difflib
import shlex
import sys
from pathlib import Path
from typing import Any

from mcp.server import MCPServer

from web_vuln_agent.mcp_servers.sandbox_server import SandboxToolService


class PatchToolService:
    """Applies scoped patches with rollback and verifies PoC blocking + functional regression."""

    def __init__(
        self,
        repo_path: Path,
        sandbox_service: SandboxToolService | None = None,
        *,
        allow_host_exec: bool = False,
    ) -> None:
        self.repo_path = repo_path.resolve()
        self.sandbox_service = sandbox_service
        self.allow_host_exec = allow_host_exec
        self._backups: dict[Path, str] = {}

    def _resolve_safe_path(self, rel_path: str) -> Path:
        candidate = (self.repo_path / rel_path).resolve()
        try:
            candidate.relative_to(self.repo_path)
        except ValueError as exc:
            raise ValueError(f"Path '{rel_path}' escapes repository root") from exc
        return candidate

    def apply_patch(
        self,
        file_path: str,
        old_text: str,
        new_text: str,
    ) -> dict[str, Any]:
        """Apply a minimal targeted code replacement within the target repository."""
        try:
            target = self._resolve_safe_path(file_path)
        except ValueError as exc:
            return {"applied": False, "error": str(exc)}

        if not target.is_file():
            return {"applied": False, "error": f"File not found: {file_path}"}

        original = target.read_text(encoding="utf-8")
        if old_text not in original:
            return {
                "applied": False,
                "error": f"Target snippet not found in {file_path}",
            }
        occurrences = original.count(old_text)
        if occurrences > 1:
            return {
                "applied": False,
                "error": (
                    f"Target snippet matched {occurrences} times in {file_path}; "
                    "provide more surrounding context."
                ),
            }

        if target not in self._backups:
            self._backups[target] = original

        updated = original.replace(old_text, new_text, 1)
        target.write_text(updated, encoding="utf-8")

        diff_lines = list(
            difflib.unified_diff(
                original.splitlines(keepends=True),
                updated.splitlines(keepends=True),
                fromfile=f"a/{file_path}",
                tofile=f"b/{file_path}",
            )
        )
        return {
            "applied": True,
            "file_path": file_path,
            "diff": "".join(diff_lines),
        }

    def revert_patch(self) -> dict[str, Any]:
        """Restore all files modified during the current patch session."""
        reverted: list[str] = []
        for path, content in self._backups.items():
            path.write_text(content, encoding="utf-8")
            reverted.append(str(path.relative_to(self.repo_path)))
        self._backups.clear()
        return {"reverted": True, "files": reverted}

    async def run_tests(
        self,
        command: str = "",
        smoke_requests: list[dict[str, Any]] | None = None,
        timeout_s: float = 60.0,
    ) -> dict[str, Any]:
        """Run repository unit tests strictly inside the Docker sandbox and/or HTTP smoke checks."""
        cmd_passed = True
        cmd_output = ""
        execution_env = "none"

        if command:
            args = shlex.split(command)
            if self.sandbox_service is not None and self.sandbox_service.session is not None:
                execution_env = "docker_sandbox"
                try:
                    rc, out = await self.sandbox_service.exec_in_sandbox(args, timeout_s=timeout_s)
                    cmd_output = out[-4096:]
                    cmd_passed = rc == 0
                except (TimeoutError, RuntimeError, OSError) as exc:
                    cmd_passed = False
                    cmd_output = f"Containerized test command failed: {exc}"
            elif self.allow_host_exec:
                execution_env = "host_explicit_override"
                try:
                    proc = await asyncio.create_subprocess_exec(
                        *args,
                        cwd=str(self.repo_path),
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.STDOUT,
                    )
                    stdout_bytes, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
                    cmd_output = stdout_bytes.decode("utf-8", errors="replace")[-4096:]
                    cmd_passed = proc.returncode == 0
                except (TimeoutError, OSError) as exc:
                    cmd_passed = False
                    cmd_output = f"Test command failed: {exc}"
            else:
                execution_env = "blocked_no_sandbox"
                cmd_passed = False
                cmd_output = (
                    "Blocked: run_tests command execution requires an active Docker sandbox "
                    "container (host execution of untrusted/LLM-modified code is disabled)."
                )

        smoke_passed = True
        smoke_results: list[dict[str, Any]] = []
        if smoke_requests and self.sandbox_service is not None:
            for req in smoke_requests:
                expected_status = int(req.get("expected_status", 200))
                req_headers = req.get("headers")
                if self.sandbox_service.identity_bound and req_headers:
                    req_headers = None
                resp = await self.sandbox_service.http_probe(
                    method=str(req.get("method", "GET")),
                    path=str(req.get("path", "/health")),
                    headers=req_headers,
                    params=req.get("params"),
                    json_body=req.get("json_body"),
                    session_name=str(
                        req.get(
                            "session_name",
                            "anonymous" if self.sandbox_service.identity_bound else "default",
                        )
                    ),
                )
                ok = int(resp["status_code"]) == expected_status
                if not ok:
                    smoke_passed = False
                smoke_results.append(
                    {
                        "path": req.get("path"),
                        "expected_status": expected_status,
                        "actual_status": resp["status_code"],
                        "ok": ok,
                    }
                )

        return {
            "passed": cmd_passed and smoke_passed,
            "command_passed": cmd_passed,
            "smoke_passed": smoke_passed,
            "execution_env": execution_env,
            "output": cmd_output,
            "smoke_results": smoke_results,
        }

    async def rerun_poc(
        self,
        poc_requests: list[dict[str, Any]],
        vuln_type: str,
        oracle_kwargs: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Replay PoC HTTP sequence and verify the deterministic oracle no longer confirms it."""
        if self.sandbox_service is None:
            return {"error": "No sandbox_service configured for rerun_poc", "poc_blocked": False}
        if not poc_requests:
            return {"error": "poc_requests is empty", "poc_blocked": False}

        if self.sandbox_service.oob_listener is not None:
            self.sandbox_service.oob_listener.events.clear()

        last_resp: dict[str, Any] = {}
        for req in poc_requests:
            req_headers = req.get("headers")
            if self.sandbox_service.identity_bound and req_headers:
                req_headers = None
            last_resp = await self.sandbox_service.http_probe(
                method=str(req.get("method", "GET")),
                path=str(req.get("path", "/")),
                headers=req_headers,
                params=req.get("params"),
                json_body=req.get("json_body"),
                data=req.get("data"),
                follow_redirects=bool(req.get("follow_redirects", False)),
                session_name=str(
                    req.get(
                        "session_name",
                        "attacker" if self.sandbox_service.identity_bound else "default",
                    )
                ),
            )

        extra = dict(oracle_kwargs or {})
        probe_id = str(last_resp.get("probe_id", ""))
        oracle_out = self.sandbox_service._evaluate_oracle(
            vuln_type=vuln_type,
            probe_id=probe_id,
            expected_token=str(extra.get("expected_token", "")),
            raw_expr=str(extra.get("raw_expr", "")),
            evaluated_marker=str(extra.get("evaluated_marker", "")),
            leaked_marker=str(extra.get("leaked_marker", "")),
            trusted_context=extra,
            allow_missing_baseline=True,
        )
        return {
            "poc_blocked": not bool(oracle_out.get("confirmed", False)),
            "last_status_code": last_resp.get("status_code"),
            "oracle": oracle_out,
        }


def create_patch_mcp_server(
    repo_path: Path,
    sandbox_service: SandboxToolService | None = None,
) -> MCPServer:
    """Create an MCPServer exposing patch application and regression verification tools."""
    service = PatchToolService(repo_path, sandbox_service=sandbox_service)
    server = MCPServer(
        name="web-vuln-patch-server",
        instructions="Apply minimal patches, revert changes, and verify PoC & test regressions.",
    )

    @server.tool()
    def apply_patch(file_path: str, old_text: str, new_text: str) -> dict[str, Any]:
        """Apply a minimal targeted code replacement and return the unified diff."""
        return service.apply_patch(file_path=file_path, old_text=old_text, new_text=new_text)

    @server.tool()
    def revert_patch() -> dict[str, Any]:
        """Revert all patched files back to their pre-patch contents."""
        return service.revert_patch()

    @server.tool()
    async def run_tests(
        command: str = "",
        smoke_requests: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Run unit tests and/or functional HTTP smoke checks after patching."""
        return await service.run_tests(command=command, smoke_requests=smoke_requests)

    @server.tool()
    async def rerun_poc(
        poc_requests: list[dict[str, Any]],
        vuln_type: str,
        oracle_kwargs: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Replay a previously confirmed PoC to verify the patch blocks exploitation."""
        return await service.rerun_poc(
            poc_requests=poc_requests,
            vuln_type=vuln_type,
            oracle_kwargs=oracle_kwargs,
        )

    return server


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    create_patch_mcp_server(target).run()
