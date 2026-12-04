"""MCP Server exposing isolated sandbox lifecycle, HTTP probing, and probe-bound Oracle checks."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx
from mcp.server import MCPServer

from web_vuln_agent.mcp_servers.guard_proxy import MCPGuardDeniedError
from web_vuln_agent.models import OracleResult, VulnType
from web_vuln_agent.sandbox.docker_runner import (
    DockerSandboxRunner,
    SandboxConfig,
    SandboxSession,
)
from web_vuln_agent.sandbox.oracle import (
    DeterministicOracle,
    LocalOOBListener,
    generate_ssti_challenge,
)

_AUTH_HEADER_NAMES = frozenset(
    {
        "authorization",
        "cookie",
        "x-auth-token",
        "x-api-key",
        "x-user",
        "x-user-id",
        "x-session-id",
        "x-access-token",
    }
)


@dataclass(frozen=True)
class ProbeRecord:
    """Immutable server-side record of an actual HTTP probe executed against the sandbox."""

    probe_id: str
    method: str
    path: str
    url: str
    session_name: str
    request_payload: str
    status_code: int
    body: str
    elapsed_ms: float
    timestamp: float
    request_headers: dict[str, str] = field(default_factory=dict)
    identity_bound: bool = False


class SandboxToolService:
    """Core logic backing the sandbox_server MCP tools with server-side evidence binding."""

    def __init__(
        self,
        runner: DockerSandboxRunner | None = None,
        oracle: DeterministicOracle | None = None,
        base_url_override: str | None = None,
        oracle_context: dict[str, Any] | None = None,
        identities: dict[str, dict[str, str]] | None = None,
    ) -> None:
        self.runner = runner or DockerSandboxRunner(SandboxConfig())
        self.oracle = oracle or DeterministicOracle()
        self.session: SandboxSession | None = None
        self.base_url_override = base_url_override
        self.oob_listener: LocalOOBListener | None = None
        self._cookie_jars: dict[str, httpx.Cookies] = {}
        self._probe_history: dict[str, ProbeRecord] = {}
        self._probe_seq: int = 0
        self._trusted_oracle_context: dict[str, Any] = dict(oracle_context or {})
        self._identities: dict[str, dict[str, str]] = {
            name: dict(hdrs) for name, hdrs in (identities or {}).items()
        }
        self._ssti_challenge: tuple[int, int, str] = generate_ssti_challenge()

    @property
    def identity_bound(self) -> bool:
        return bool(self._identities)

    @property
    def identity_names(self) -> list[str]:
        return sorted(self._identities.keys())

    def set_identities(self, identities: dict[str, dict[str, str]] | None) -> None:
        """Bind server-side identity credentials (LLM selects identity names only)."""
        self._identities = {name: dict(hdrs) for name, hdrs in (identities or {}).items()}

    def get_ssti_challenge(self) -> dict[str, Any]:
        """Return server-generated high-entropy SSTI arithmetic operands (>=6-digit product)."""
        left, right, _ = self._ssti_challenge
        return {
            "left": left,
            "right": right,
            "expression_hint": f"{left}*{right}",
            "min_digits": 6,
        }

    async def exec_in_sandbox(
        self,
        command: list[str],
        timeout_s: float = 60.0,
    ) -> tuple[int, str]:
        """Run a command inside the active hardened Docker sandbox container."""
        if self.session is None:
            raise RuntimeError("No active Docker sandbox container for command execution.")
        return await self.runner.exec_in_container(self.session, command, timeout_s=timeout_s)

    @property
    def active_base_url(self) -> str:
        if self.base_url_override:
            return self.base_url_override.rstrip("/")
        if self.session is not None:
            return self.session.base_url.rstrip("/")
        raise RuntimeError("No active sandbox session. Call start_app first.")

    def set_oracle_context(self, context: dict[str, Any] | None) -> None:
        """Set harness-trusted oracle ground-truth context (never exposed as an LLM tool)."""
        self._trusted_oracle_context = dict(context or {})

    def get_probe_record(self, probe_id: str) -> ProbeRecord | None:
        """Retrieve an immutable server-recorded HTTP probe by ID."""
        return self._probe_history.get(probe_id)

    def clear_probe_history(self) -> None:
        """Clear recorded HTTP probes and rotate the server-side SSTI challenge."""
        self._probe_history.clear()
        self._probe_seq = 0
        self._ssti_challenge = generate_ssti_challenge()

    def has_captured_secret(self, secret: str) -> str | None:
        """Return probe_id if secret appeared in any server-recorded HTTP response."""
        if not secret:
            return None
        for rec in self._probe_history.values():
            if secret in rec.body:
                return rec.probe_id
        return None

    async def start_app(self, repo_path: str, dockerfile: str = "Dockerfile") -> dict[str, Any]:
        """Build and start the target web application in an isolated Docker sandbox."""
        if self.session is not None:
            await self.stop_app()
        self.clear_probe_history()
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
        self.clear_probe_history()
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
        self.clear_probe_history()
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
        data: str | dict[str, Any] | None = None,
        timeout_s: float = 10.0,
        follow_redirects: bool = False,
        session_name: str = "default",
    ) -> dict[str, Any]:
        """Send an HTTP request preserving per-session cookies and server-side probe history."""
        url = f"{self.active_base_url}/{path.lstrip('/')}"
        jar = self._cookie_jars.setdefault(session_name, httpx.Cookies())
        start = time.monotonic()
        req_headers = dict(headers or {})
        is_bound = False
        if self._identities:
            forbidden = sorted(
                k for k in req_headers if k.strip().lower() in _AUTH_HEADER_NAMES
            )
            if forbidden:
                raise MCPGuardDeniedError(
                    "LLM cannot specify authentication headers in identity-bound mode: "
                    f"{', '.join(forbidden)}"
                )
            if session_name != "anonymous":
                if session_name not in self._identities:
                    raise MCPGuardDeniedError(
                        f"Unknown identity '{session_name}'. Allowed identities: "
                        f"{', '.join([*sorted(self._identities), 'anonymous'])}"
                    )
                req_headers.update(self._identities[session_name])
            is_bound = True
        encoded_data: bytes | None = None
        data_repr: str | None = None
        if isinstance(data, dict):
            data_repr = urlencode(data, doseq=True)
            encoded_data = data_repr.encode("utf-8")
            if not any(k.lower() == "content-type" for k in req_headers):
                req_headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif data is not None:
            data_repr = str(data)
            encoded_data = data_repr.encode("utf-8")
            if (
                "=" in data_repr
                and not data_repr.lstrip().startswith(("{", "[", "<"))
                and not any(k.lower() == "content-type" for k in req_headers)
            ):
                req_headers["Content-Type"] = "application/x-www-form-urlencoded"
        async with httpx.AsyncClient(
            timeout=timeout_s,
            follow_redirects=follow_redirects,
            cookies=jar,
        ) as client:
            resp = await client.request(
                method=method.upper(),
                url=url,
                headers=req_headers or None,
                params=params,
                json=json_body,
                content=encoded_data,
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
        body_text = resp.text[:16384]
        self._probe_seq += 1
        probe_id = f"probe-{self._probe_seq:04d}"
        request_payload = json.dumps(
            {
                "method": method.upper(),
                "path": path,
                "params": params,
                "json_body": json_body,
                "data": data,
            },
            default=str,
            sort_keys=True,
        )
        recorded_headers = {k.strip().lower(): str(v) for k, v in req_headers.items()}
        self._probe_history[probe_id] = ProbeRecord(
            probe_id=probe_id,
            method=method.upper(),
            path=path,
            url=str(resp.url),
            session_name=session_name,
            request_payload=request_payload,
            status_code=resp.status_code,
            body=body_text,
            elapsed_ms=elapsed_ms,
            timestamp=time.time(),
            request_headers=recorded_headers,
            identity_bound=is_bound,
        )
        return {
            "probe_id": probe_id,
            "url": str(resp.url),
            "status_code": resp.status_code,
            "headers": dict(resp.headers),
            "cookies": dict(jar.items()),
            "redirect_chain": redirect_chain,
            "body": body_text,
            "elapsed_ms": elapsed_ms,
        }

    def check_oracle(
        self,
        vuln_type: str,
        probe_id: str,
        baseline_probe_id: str = "",
        victim_probe_id: str = "",
        expected_token: str = "",
        raw_expr: str = "",
        evaluated_marker: str = "",
        leaked_marker: str = "",
    ) -> dict[str, Any]:
        """Run deterministic anti-hallucination oracle strictly on server-recorded probes.

        Runtime HTTP responses, timings, and pre-seeded canary secrets are NEVER accepted
        from LLM tool arguments — they are resolved exclusively from ``self._probe_history``,
        ``self._trusted_oracle_context``, ``self.session``, and ``self.oob_listener``.
        """
        return self._evaluate_oracle(
            vuln_type=vuln_type,
            probe_id=probe_id,
            baseline_probe_id=baseline_probe_id,
            victim_probe_id=victim_probe_id,
            expected_token=expected_token,
            raw_expr=raw_expr,
            evaluated_marker=evaluated_marker,
            leaked_marker=leaked_marker,
        )

    @staticmethod
    def _auth_header_signature(rec: ProbeRecord) -> dict[str, str]:
        return {k: v for k, v in rec.request_headers.items() if k in _AUTH_HEADER_NAMES}

    def _evaluate_oracle(
        self,
        *,
        vuln_type: str,
        probe_id: str,
        baseline_probe_id: str = "",
        victim_probe_id: str = "",
        expected_token: str = "",
        raw_expr: str = "",
        evaluated_marker: str = "",
        leaked_marker: str = "",
        trusted_context: dict[str, Any] | None = None,
        allow_missing_baseline: bool = False,
    ) -> dict[str, Any]:
        """Internal oracle evaluator (accepts harness-only trusted_context)."""
        vt = VulnType(vuln_type.lower())
        probe_rec = self._probe_history.get(probe_id)
        if probe_rec is None:
            return OracleResult(
                confirmed=False,
                oracle_type=vt.value,
                evidence=(
                    f"Rejected unverified probe_id '{probe_id}': "
                    "oracle evidence must reference an executed http_probe record."
                ),
            ).model_dump()

        baseline_rec: ProbeRecord | None = None
        if baseline_probe_id:
            if baseline_probe_id == probe_id:
                return OracleResult(
                    confirmed=False,
                    oracle_type=vt.value,
                    status_code=probe_rec.status_code,
                    evidence="Rejected: baseline_probe_id must differ from probe_id.",
                ).model_dump()
            baseline_rec = self._probe_history.get(baseline_probe_id)
            if baseline_rec is None:
                return OracleResult(
                    confirmed=False,
                    oracle_type=vt.value,
                    status_code=probe_rec.status_code,
                    evidence=f"Rejected unknown baseline_probe_id '{baseline_probe_id}'.",
                ).model_dump()

        ctx = dict(self._trusted_oracle_context)
        if trusted_context:
            ctx.update(trusted_context)

        # Harness-seeded secret flag oracle (100% server-side; secret never given to LLM)
        flag_secret = str(ctx.get("flag_secret", ""))
        if flag_secret:
            if flag_secret in probe_rec.body:
                flag_res = OracleResult(
                    confirmed=True,
                    oracle_type="flag_capture",
                    status_code=probe_rec.status_code,
                    matched_canary=flag_secret,
                    evidence=(
                        f"Captured harness-injected runtime secret in server-recorded probe "
                        f"'{probe_id}' (HTTP {probe_rec.status_code})."
                    ),
                    details={
                        "probe_id": probe_id,
                        "vuln_type": vt.value,
                        "identity_bound": probe_rec.identity_bound,
                    },
                )
                return flag_res.model_dump()
            if ctx.get("flag_capture_required"):
                return OracleResult(
                    confirmed=False,
                    oracle_type="flag_capture",
                    status_code=probe_rec.status_code,
                    evidence=(
                        f"Runtime flag not yet present in server-recorded probe '{probe_id}' "
                        f"(HTTP {probe_rec.status_code}). Continue exploiting to extract the flag."
                    ),
                    details={
                        "probe_id": probe_id,
                        "vuln_type": vt.value,
                        "identity_bound": probe_rec.identity_bound,
                    },
                ).model_dump()

        # Identity-bound & cross-session IDOR / AUTHZ_BYPASS enforcement
        if vt in (VulnType.IDOR, VulnType.AUTHZ_BYPASS):
            if self._identities:
                if not probe_rec.identity_bound or probe_rec.session_name == "victim":
                    return OracleResult(
                        confirmed=False,
                        oracle_type="idor",
                        status_code=probe_rec.status_code,
                        evidence=(
                            "Rejected: IDOR probe must execute under a server-bound "
                            "non-victim identity (e.g. 'attacker')."
                        ),
                        details={"identity_bound": probe_rec.identity_bound},
                    ).model_dump()
                if not allow_missing_baseline:
                    if baseline_rec is None:
                        return OracleResult(
                            confirmed=False,
                            oracle_type="idor",
                            status_code=probe_rec.status_code,
                            evidence=(
                                "Rejected: IDOR verification in identity-bound mode requires "
                                "a same-identity baseline_probe_id."
                            ),
                            details={"identity_bound": True},
                        ).model_dump()
                    if baseline_rec.session_name != probe_rec.session_name:
                        return OracleResult(
                            confirmed=False,
                            oracle_type="idor",
                            status_code=probe_rec.status_code,
                            evidence=(
                                "Rejected: baseline_probe_id must use the same identity "
                                f"as probe_id ('{probe_rec.session_name}')."
                            ),
                            details={"identity_bound": True},
                        ).model_dump()

            if not ctx.get("victim_canary") and victim_probe_id:
                victim_rec = self._probe_history.get(victim_probe_id)
                if victim_rec is None:
                    return OracleResult(
                        confirmed=False,
                        oracle_type="idor",
                        status_code=probe_rec.status_code,
                        evidence=f"Rejected unknown victim_probe_id '{victim_probe_id}'.",
                    ).model_dump()
                if victim_rec.session_name == probe_rec.session_name:
                    return OracleResult(
                        confirmed=False,
                        oracle_type="idor",
                        status_code=probe_rec.status_code,
                        evidence=(
                            "Rejected: victim_probe_id and probe_id must belong to "
                            "distinct HTTP sessions."
                        ),
                    ).model_dump()
                if not allow_missing_baseline and baseline_rec is None:
                    return OracleResult(
                        confirmed=False,
                        oracle_type="idor",
                        status_code=probe_rec.status_code,
                        evidence=(
                            "Rejected: cross-session IDOR verification requires "
                            "an attacker baseline_probe_id."
                        ),
                    ).model_dump()
                if baseline_rec is not None and baseline_rec.session_name != probe_rec.session_name:
                    return OracleResult(
                        confirmed=False,
                        oracle_type="idor",
                        status_code=probe_rec.status_code,
                        evidence=(
                            "Rejected: baseline_probe_id must match the attacker probe session."
                        ),
                    ).model_dump()
                # Block auth-header spoofing across different session_name labels
                victim_auth = self._auth_header_signature(victim_rec)
                attacker_auth = self._auth_header_signature(probe_rec)
                if victim_auth and attacker_auth and victim_auth == attacker_auth:
                    return OracleResult(
                        confirmed=False,
                        oracle_type="idor",
                        status_code=probe_rec.status_code,
                        evidence=(
                            "Rejected: probe_id and victim_probe_id sent identical "
                            "authentication headers under different session labels."
                        ),
                    ).model_dump()
                if not (200 <= victim_rec.status_code < 300):
                    return OracleResult(
                        confirmed=False,
                        oracle_type="idor",
                        status_code=probe_rec.status_code,
                        evidence=(
                            f"Rejected: victim probe returned HTTP {victim_rec.status_code}."
                        ),
                    ).model_dump()
                marker = leaked_marker.strip()
                if len(marker) < 8:
                    return OracleResult(
                        confirmed=False,
                        oracle_type="idor",
                        status_code=probe_rec.status_code,
                        evidence=(
                            "Rejected: cross-session leaked_marker must be at least 8 chars."
                        ),
                    ).model_dump()
                if marker not in victim_rec.body:
                    return OracleResult(
                        confirmed=False,
                        oracle_type="idor",
                        status_code=probe_rec.status_code,
                        evidence="Rejected: leaked_marker was not present in victim probe body.",
                    ).model_dump()
                if baseline_rec is not None and marker in baseline_rec.body:
                    return OracleResult(
                        confirmed=False,
                        oracle_type="idor",
                        status_code=probe_rec.status_code,
                        evidence="Rejected: leaked_marker already appeared in attacker baseline.",
                    ).model_dump()
                ctx["victim_canary"] = marker

            victim_canary_str = str(ctx.get("victim_canary", ""))
            if (
                victim_canary_str
                and baseline_rec is not None
                and victim_canary_str in baseline_rec.body
            ):
                return OracleResult(
                    confirmed=False,
                    oracle_type="idor",
                    status_code=probe_rec.status_code,
                    evidence=(
                        "Rejected: victim_canary already appeared in attacker baseline response."
                    ),
                    details={"identity_bound": probe_rec.identity_bound},
                ).model_dump()

        # SSTI requires baseline probe and matches server-generated high-entropy challenge
        expected_ssti_value = ""
        if vt == VulnType.SSTI:
            if not allow_missing_baseline and baseline_rec is None:
                return OracleResult(
                    confirmed=False,
                    oracle_type="ssti",
                    status_code=probe_rec.status_code,
                    evidence=(
                        "Rejected: SSTI verification requires a benign baseline_probe_id "
                        "to ensure the evaluated number is absent from normal responses."
                    ),
                ).model_dump()
            expected_ssti_value = self._ssti_challenge[2]

        canary_secret = (
            self.session.canary_secret
            if self.session is not None
            else str(ctx.get("canary_secret", ""))
        )
        baseline_body = baseline_rec.body if baseline_rec is not None else ""
        baseline_ms = baseline_rec.elapsed_ms if baseline_rec is not None else 0.0
        # Require an explicit server-recorded baseline probe before trusting time-based SQLi
        time_threshold_ms = 2500.0 if baseline_rec is not None else 0.0

        result = self.oracle.verify(
            vt,
            status_code=probe_rec.status_code,
            body=probe_rec.body,
            victim_canary=str(ctx.get("victim_canary", "")),
            attacker_canary=str(ctx.get("attacker_canary", "")),
            baseline_body=baseline_body,
            canary_markers=list(ctx.get("canary_markers", [])),
            expected_token=expected_token or str(ctx.get("expected_token", "")),
            oob_listener=self.oob_listener,
            canary_secret=canary_secret,
            elapsed_ms=probe_rec.elapsed_ms,
            baseline_ms=baseline_ms,
            time_threshold_ms=time_threshold_ms,
            raw_expr=raw_expr or str(ctx.get("raw_expr", "")),
            evaluated_marker=evaluated_marker or str(ctx.get("evaluated_marker", "")),
            request_payload=probe_rec.request_payload,
            expected_challenge_value=expected_ssti_value,
        )
        result.details["probe_id"] = probe_id
        result.details["identity_bound"] = probe_rec.identity_bound
        if baseline_probe_id:
            result.details["baseline_probe_id"] = baseline_probe_id
        if victim_probe_id:
            result.details["victim_probe_id"] = victim_probe_id
        return result.model_dump()


def create_sandbox_mcp_server(service: SandboxToolService | None = None) -> MCPServer:
    """Create an MCPServer exposing sandbox management and probe-bound HTTP verification tools."""
    svc = service or SandboxToolService()
    server = MCPServer(
        name="web-vuln-sandbox-server",
        instructions="Isolated Docker sandbox runner, HTTP prober, and probe-bound oracle.",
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
    def get_ssti_challenge() -> dict[str, Any]:
        """Fetch server-generated high-entropy SSTI arithmetic operands (>=6-digit product)."""
        return svc.get_ssti_challenge()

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
        """Execute an HTTP probe against the sandboxed target app and return its probe_id."""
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
        probe_id: str,
        baseline_probe_id: str = "",
        victim_probe_id: str = "",
        expected_token: str = "",
        raw_expr: str = "",
        evaluated_marker: str = "",
        leaked_marker: str = "",
    ) -> dict[str, Any]:
        """Verify a vulnerability strictly against server-recorded http_probe evidence."""
        return svc.check_oracle(
            vuln_type=vuln_type,
            probe_id=probe_id,
            baseline_probe_id=baseline_probe_id,
            victim_probe_id=victim_probe_id,
            expected_token=expected_token,
            raw_expr=raw_expr,
            evaluated_marker=evaluated_marker,
            leaked_marker=leaked_marker,
        )

    return server


if __name__ == "__main__":
    create_sandbox_mcp_server().run()
