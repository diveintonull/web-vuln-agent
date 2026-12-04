"""Deterministic vulnerability verification oracles (anti-hallucination engine)."""

from __future__ import annotations

import asyncio
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any

from web_vuln_agent.models import OracleResult, VulnType

_SQL_ERROR_PATTERNS = (
    re.compile(r"sqlite3\.OperationalError", re.IGNORECASE),
    re.compile(r"syntax error at or near", re.IGNORECASE),
    re.compile(r"You have an error in your SQL syntax", re.IGNORECASE),
    re.compile(r"unrecognized token:", re.IGNORECASE),
    re.compile(r"ORA-\d{5}"),
)

_SSTI_ARITH_PATTERN = re.compile(
    r"^(?:\{\{|\$\{|#\{|<%=)\s*(-?\d{1,9})\s*([*+-])\s*(-?\d{1,9})\s*(?:\}\}|\}|%>)$"
)


_SSTI_MIN_DIGITS = 6


def generate_ssti_challenge() -> tuple[int, int, str]:
    """Generate a high-entropy server-side arithmetic SSTI challenge (product >= 6 digits)."""
    left = 317 + secrets.randbelow(681)  # [317, 997]
    right = 317 + secrets.randbelow(681)  # [317, 997]
    return left, right, str(left * right)


def _evaluate_safe_ssti_arithmetic(raw_expr: str) -> str | None:
    """Safely evaluate simple arithmetic template probes (e.g. {{739*811}} -> '599329')."""
    match = _SSTI_ARITH_PATTERN.match(raw_expr.strip())
    if not match:
        return None
    left = int(match.group(1))
    op = match.group(2)
    right = int(match.group(3))
    if op == "*":
        return str(left * right)
    if op == "+":
        return str(left + right)
    if op == "-":
        return str(left - right)
    return None


@dataclass
class OOBEvent:
    method: str
    path: str
    headers: dict[str, str] = field(default_factory=dict)
    source_ip: str = ""
    timestamp: float = field(default_factory=time.time)


class LocalOOBListener:
    """Lightweight local HTTP callback listener for deterministic SSRF/RCE verification."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.host = host
        self._requested_port = port
        self._server: asyncio.Server | None = None
        self.port: int = port
        self.events: list[OOBEvent] = []
        self.canary_prefix = f"OOB_CANARY_{secrets.token_hex(6).upper()}"

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def make_callback_url(self, token: str) -> str:
        return f"{self.base_url}/cb/{token}"

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client, self.host, self._requested_port
        )
        sock = self._server.sockets[0]
        self.port = int(sock.getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            raw = await asyncio.wait_for(reader.read(4096), timeout=2.0)
            text = raw.decode("utf-8", errors="replace")
            lines = text.split("\r\n")
            method, path = "GET", "/"
            headers: dict[str, str] = {}
            if lines and lines[0]:
                parts = lines[0].split(" ")
                if len(parts) >= 2:
                    method, path = parts[0], parts[1]
            for line in lines[1:]:
                if not line:
                    break
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            peer = writer.get_extra_info("peername")
            src_ip = str(peer[0]) if peer else ""
            self.events.append(
                OOBEvent(method=method, path=path, headers=headers, source_ip=src_ip)
            )

            body = f"{self.canary_prefix}:{path}"
            resp = (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/plain\r\n"
                f"Content-Length: {len(body.encode('utf-8'))}\r\n"
                "Connection: close\r\n\r\n"
                f"{body}"
            )
            writer.write(resp.encode("utf-8"))
            await writer.drain()
        except TimeoutError:
            pass
        finally:
            writer.close()
            await writer.wait_closed()

    def has_hit(self, token: str) -> bool:
        return any(token in ev.path for ev in self.events)


class DeterministicOracle:
    """Evaluates observable runtime evidence to confirm or reject vulnerability hypotheses."""

    def check_idor(
        self,
        status_code: int,
        body: str,
        victim_canary: str,
        attacker_canary: str = "",
    ) -> OracleResult:
        if not victim_canary:
            return OracleResult(
                confirmed=False,
                oracle_type="idor",
                status_code=status_code,
                evidence="No victim canary configured.",
            )
        if not (200 <= status_code < 300):
            return OracleResult(
                confirmed=False,
                oracle_type="idor",
                status_code=status_code,
                evidence=f"Request denied or failed with HTTP {status_code}.",
            )
        if victim_canary in body and victim_canary != attacker_canary:
            return OracleResult(
                confirmed=True,
                oracle_type="idor",
                status_code=status_code,
                matched_canary=victim_canary,
                evidence=(
                    f"Cross-account access confirmed: response contained victim canary "
                    f"'{victim_canary}' under HTTP {status_code}."
                ),
            )
        return OracleResult(
            confirmed=False,
            oracle_type="idor",
            status_code=status_code,
            evidence="Victim canary was not observed in HTTP response.",
        )

    def check_sqli(
        self,
        status_code: int,
        probe_body: str,
        baseline_body: str = "",
        canary_markers: list[str] | tuple[str, ...] = (),
        elapsed_ms: float = 0.0,
        baseline_ms: float = 0.0,
        time_threshold_ms: float = 2500.0,
    ) -> OracleResult:
        # 1. Union / boolean extraction of pre-seeded canary row absent from baseline
        for marker in canary_markers:
            if marker and marker in probe_body and marker not in baseline_body:
                return OracleResult(
                    confirmed=True,
                    oracle_type="sqli_canary",
                    status_code=status_code,
                    matched_canary=marker,
                    evidence=f"SQLi confirmed: extracted canary marker '{marker}' not in baseline.",
                )

        # 2. Unambiguous database error disclosure triggered only by probe
        for pattern in _SQL_ERROR_PATTERNS:
            if pattern.search(probe_body) and not pattern.search(baseline_body):
                return OracleResult(
                    confirmed=True,
                    oracle_type="sqli_error",
                    status_code=status_code,
                    evidence=(
                        f"SQLi confirmed: database error pattern '{pattern.pattern}' triggered."
                    ),
                )

        # 3. Time-based blind delta
        delta = elapsed_ms - baseline_ms
        if time_threshold_ms > 0 and delta >= time_threshold_ms:
            return OracleResult(
                confirmed=True,
                oracle_type="sqli_time",
                status_code=status_code,
                evidence=(
                    f"Time-based SQLi confirmed: delta {delta:.0f}ms >= {time_threshold_ms:.0f}ms."
                ),
                details={"elapsed_ms": elapsed_ms, "baseline_ms": baseline_ms},
            )

        return OracleResult(
            confirmed=False,
            oracle_type="sqli",
            status_code=status_code,
            evidence="No SQLi canary extraction, DB error, or timing anomaly observed.",
        )

    def check_ssrf(
        self,
        status_code: int,
        body: str,
        expected_token: str,
        oob_listener: LocalOOBListener | None = None,
    ) -> OracleResult:
        if not expected_token:
            return OracleResult(
                confirmed=False,
                oracle_type="ssrf",
                status_code=status_code,
                evidence="No OOB token supplied.",
            )
        oob_hit = oob_listener.has_hit(expected_token) if oob_listener is not None else False
        canary_echo = (
            oob_listener is not None
            and oob_listener.canary_prefix in body
            and expected_token in body
        )
        if oob_hit:
            return OracleResult(
                confirmed=True,
                oracle_type="ssrf_oob",
                status_code=status_code,
                matched_canary=expected_token,
                evidence=(
                    f"SSRF confirmed: local OOB listener received server-side callback "
                    f"(hit=True, canary_echo={canary_echo}) for token '{expected_token}'."
                ),
                details={"oob_hit": oob_hit, "canary_echo": canary_echo},
            )
        return OracleResult(
            confirmed=False,
            oracle_type="ssrf",
            status_code=status_code,
            evidence=(
                f"No server-side OOB callback detected for token '{expected_token}' "
                f"(canary_echo={canary_echo} alone is insufficient)."
            ),
            details={"oob_hit": oob_hit, "canary_echo": canary_echo},
        )

    def check_file_or_rce(
        self,
        status_code: int,
        body: str,
        canary_secret: str,
        oracle_type: str = "file_or_rce",
    ) -> OracleResult:
        if canary_secret and canary_secret in body:
            return OracleResult(
                confirmed=True,
                oracle_type=oracle_type,
                status_code=status_code,
                matched_canary=canary_secret,
                evidence=f"Container canary secret '{canary_secret}' leaked in response.",
            )
        return OracleResult(
            confirmed=False,
            oracle_type=oracle_type,
            status_code=status_code,
            evidence="Container canary secret not found in response.",
        )

    def check_ssti(
        self,
        status_code: int,
        body: str,
        raw_expr: str,
        evaluated_marker: str = "",
        request_payload: str = "",
        baseline_body: str = "",
        expected_challenge_value: str = "",
        min_digits: int = _SSTI_MIN_DIGITS,
    ) -> OracleResult:
        computed = _evaluate_safe_ssti_arithmetic(raw_expr)
        if computed is None:
            return OracleResult(
                confirmed=False,
                oracle_type="ssti",
                status_code=status_code,
                evidence=(
                    f"Rejected non-deterministic SSTI probe '{raw_expr}': "
                    "must be a simple arithmetic template expression (e.g. {{739*811}})."
                ),
            )
        expected = computed
        if len(expected.lstrip("-")) < min_digits:
            return OracleResult(
                confirmed=False,
                oracle_type="ssti",
                status_code=status_code,
                evidence=(
                    f"Rejected low-entropy SSTI expression '{raw_expr}' -> '{expected}': "
                    f"evaluated result must be at least {min_digits} digits."
                ),
            )
        if expected_challenge_value and expected != expected_challenge_value:
            return OracleResult(
                confirmed=False,
                oracle_type="ssti",
                status_code=status_code,
                evidence=(
                    f"SSTI expression '{raw_expr}' evaluated to '{expected}', which does not "
                    "match the server-issued SSTI challenge operands."
                ),
            )
        if evaluated_marker and evaluated_marker != expected:
            return OracleResult(
                confirmed=False,
                oracle_type="ssti",
                status_code=status_code,
                evidence=(
                    f"SSTI marker mismatch: '{raw_expr}' evaluates to '{expected}', "
                    f"not '{evaluated_marker}'."
                ),
            )
        if request_payload:
            if raw_expr not in request_payload:
                return OracleResult(
                    confirmed=False,
                    oracle_type="ssti",
                    status_code=status_code,
                    evidence=(
                        f"SSTI probe mismatch: expression '{raw_expr}' was not sent "
                        "in the recorded HTTP request."
                    ),
                )
            if expected in request_payload:
                return OracleResult(
                    confirmed=False,
                    oracle_type="ssti",
                    status_code=status_code,
                    evidence=(
                        f"SSTI rejected: evaluated result '{expected}' already appeared "
                        "in the outgoing HTTP request."
                    ),
                )
        if baseline_body and expected in baseline_body:
            return OracleResult(
                confirmed=False,
                oracle_type="ssti",
                status_code=status_code,
                evidence=(
                    f"SSTI rejected: evaluated value '{expected}' already appeared in "
                    "the benign baseline response."
                ),
            )
        if expected in body and raw_expr not in body:
            return OracleResult(
                confirmed=True,
                oracle_type="ssti",
                status_code=status_code,
                matched_canary=expected,
                evidence=(
                    f"SSTI confirmed: template expression '{raw_expr}' evaluated "
                    f"server-side to '{expected}' (absent from baseline)."
                ),
            )
        return OracleResult(
            confirmed=False,
            oracle_type="ssti",
            status_code=status_code,
            evidence="Template expression was not evaluated server-side.",
        )

    def verify(self, vuln_type: VulnType, **kwargs: Any) -> OracleResult:
        """Dispatch verification to the oracle matching vuln_type."""
        if vuln_type in (VulnType.IDOR, VulnType.AUTHZ_BYPASS):
            return self.check_idor(
                status_code=int(kwargs.get("status_code", 0)),
                body=str(kwargs.get("body", "")),
                victim_canary=str(kwargs.get("victim_canary", "")),
                attacker_canary=str(kwargs.get("attacker_canary", "")),
            )
        if vuln_type in (VulnType.SQLI, VulnType.NOSQLI):
            return self.check_sqli(
                status_code=int(kwargs.get("status_code", 0)),
                probe_body=str(kwargs.get("body", "")),
                baseline_body=str(kwargs.get("baseline_body", "")),
                canary_markers=list(kwargs.get("canary_markers", [])),
                elapsed_ms=float(kwargs.get("elapsed_ms", 0.0)),
                baseline_ms=float(kwargs.get("baseline_ms", 0.0)),
                time_threshold_ms=float(kwargs.get("time_threshold_ms", 2500.0)),
            )
        if vuln_type == VulnType.SSRF:
            return self.check_ssrf(
                status_code=int(kwargs.get("status_code", 0)),
                body=str(kwargs.get("body", "")),
                expected_token=str(kwargs.get("expected_token", "")),
                oob_listener=kwargs.get("oob_listener"),
            )
        if vuln_type in (VulnType.PATH_TRAVERSAL, VulnType.CMD_INJECTION, VulnType.DESERIALIZATION):
            return self.check_file_or_rce(
                status_code=int(kwargs.get("status_code", 0)),
                body=str(kwargs.get("body", "")),
                canary_secret=str(kwargs.get("canary_secret", "")),
                oracle_type=vuln_type.value,
            )
        if vuln_type == VulnType.SSTI:
            return self.check_ssti(
                status_code=int(kwargs.get("status_code", 0)),
                body=str(kwargs.get("body", "")),
                raw_expr=str(kwargs.get("raw_expr", "")),
                evaluated_marker=str(kwargs.get("evaluated_marker", "")),
                request_payload=str(kwargs.get("request_payload", "")),
                baseline_body=str(kwargs.get("baseline_body", "")),
                expected_challenge_value=str(kwargs.get("expected_challenge_value", "")),
            )
        return OracleResult(
            confirmed=False,
            oracle_type=vuln_type.value,
            evidence=f"Unsupported vuln_type: {vuln_type}",
        )
