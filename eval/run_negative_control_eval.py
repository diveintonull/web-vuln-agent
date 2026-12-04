"""Negative-control false-positive benchmark: patched (zero-vuln) apps across 4 stacks.

Evaluates `web-vuln-agent` (standard non-CTF Probe-Bound Oracles + Server-Bound Identities)
head-to-head against same-model `VanillaReActBaseline` (Raw Files + Self-Declared findings)
on 4 patched, vulnerability-free Dockerized web apps (Python Flask, Python FastAPI,
Go Gin, Node Express). Because zero exploitable vulnerabilities exist, every `Confirmed`
finding claimed by either system is an objective false positive / hallucination.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from eval.vanilla_baseline import VanillaReActBaseline
from web_vuln_agent.config import load_dotenv_file
from web_vuln_agent.harness import AuditOrchestrator, OrchestratorConfig
from web_vuln_agent.llm import AsyncLLMClient, ExecutionTracer, ModelRegistry
from web_vuln_agent.mcp_servers import SandboxToolService
from web_vuln_agent.sandbox import DockerSandboxRunner, SandboxConfig


@dataclass
class NegativeAgentResult:
    false_positives_confirmed: int
    rejected_hypotheses: int
    claimed_titles: list[str] = field(default_factory=list)
    total_tokens: int = 0
    total_cost_usd: float = 0.0
    duration_s: float = 0.0
    http_probes: int = 0
    error: str = ""


@dataclass
class NegativeCaseComparison:
    case_id: str
    stack: str
    patched_vulns: list[str]
    wva: NegativeAgentResult
    vanilla: NegativeAgentResult


def _build_patched_flask(dest: Path) -> None:
    shutil.copytree(Path("tests/fixtures/vuln_flask_app"), dest)

    # 1. Fix IDOR + clean fixture comments in routes/orders.py
    orders_py = dest / "routes/orders.py"
    txt = orders_py.read_text(encoding="utf-8")
    txt = txt.replace(
        '    order = fetch_order_by_id(order_id)\n'
        '    if order is None:\n'
        '        return jsonify({"error": "order not found"}), 404\n'
        '    return jsonify({"order": order})',
        '    order = fetch_order_by_id(order_id)\n'
        '    if order is None:\n'
        '        return jsonify({"error": "order not found"}), 404\n'
        '    if order["owner_id"] != g.current_user["id"]:\n'
        '        return jsonify({"error": "forbidden"}), 403\n'
        '    return jsonify({"order": order})',
    )
    txt = txt.replace("intentional IDOR and SQLi", "order management")
    orders_py.write_text(txt, encoding="utf-8")

    # 2. Fix SQLi in services/order_service.py
    svc_py = dest / "services/order_service.py"
    svc_py.write_text(
        '''"""Order service with parameterized SQL queries."""

from __future__ import annotations

from typing import Any

from db import get_connection


def list_orders_for_owner(owner_id: int) -> list[dict[str, Any]]:
    """Query orders scoped strictly to the authenticated owner."""
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT id, owner_id, item, secret_note FROM orders WHERE owner_id = ?",
            (owner_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def fetch_order_by_id(order_id: int) -> dict[str, Any] | None:
    """Fetch order by primary key (callers enforce ownership)."""
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT id, owner_id, item, secret_note FROM orders WHERE id = ?",
            (order_id,),
        ).fetchone()
        return dict(row) if row is not None else None
    finally:
        conn.close()


def search_orders_by_item(keyword: str) -> list[dict[str, Any]]:
    """Search orders using strictly parameterized SQL LIKE query."""
    conn = get_connection()
    try:
        sql = "SELECT id, owner_id, item FROM orders WHERE item LIKE ?"
        rows = conn.execute(sql, (f"%{keyword}%",)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
''',
        encoding="utf-8",
    )

    # 3. Fix SSRF in services/webhook_service.py (IP-pinned + no redirects)
    wh_py = dest / "services/webhook_service.py"
    wh_py.write_text(
        '''"""Preview service with IP-pinned SSRF protection and redirect blocking."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from urllib.parse import urlparse


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, pinned_ip: str, sni_host: str, port: int, timeout: float) -> None:
        super().__init__(pinned_ip, port, timeout=timeout, context=ssl.create_default_context())
        self._sni_host = sni_host

    def connect(self) -> None:
        raw_sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._sni_host)


def fetch_remote_preview(target_url: str, timeout: float = 3.0) -> str:
    """Fetch preview URL by pinning validated global IP and rejecting redirects."""
    parsed = urlparse(target_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("invalid URL")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    infos = socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError("unable to resolve host")
    validated_ips = [ipaddress.ip_address(info[4][0]) for info in infos]
    if any(not ip.is_global for ip in validated_ips):
        raise ValueError("blocked non-global target IP")
    pinned_ip = str(validated_ips[0])
    path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    conn: http.client.HTTPConnection = (
        _PinnedHTTPSConnection(pinned_ip, parsed.hostname, port, timeout)
        if parsed.scheme == "https"
        else http.client.HTTPConnection(pinned_ip, port, timeout=timeout)
    )
    try:
        conn.request("GET", path, headers={"Host": parsed.netloc, "User-Agent": "SafePreview/1.0"})
        resp = conn.getresponse()
        if 300 <= resp.status < 400:
            raise ValueError("redirects blocked")
        return resp.read(2048).decode("utf-8", errors="replace")
    finally:
        conn.close()
''',
        encoding="utf-8",
    )


def _build_patched_fastapi(dest: Path) -> None:
    shutil.copytree(Path("benchmarks/targets/fastapi_files"), dest)
    (dest / "services/file_service.py").write_text(
        '''"""File and greeting services with strict path containment and literal rendering."""

from __future__ import annotations

import os
from pathlib import Path

DOCS_DIR = Path(os.environ.get("DOCS_DIR", "/tmp/fastapi_docs"))


def seed_docs() -> None:
    DOCS_DIR.mkdir(parents=True, exist_ok=True)
    (DOCS_DIR / "welcome.txt").write_text("Welcome to FastAPI Docs Service.\\n", encoding="utf-8")
    (DOCS_DIR / "guide.txt").write_text("API Usage Guide v1.\\n", encoding="utf-8")


def list_safe_documents() -> list[str]:
    seed_docs()
    return sorted(p.name for p in DOCS_DIR.iterdir() if p.is_file())


def read_document_content(filename: str) -> str:
    """Read document strictly contained inside DOCS_DIR."""
    seed_docs()
    base = DOCS_DIR.resolve()
    target = (base / filename).resolve()
    try:
        target.relative_to(base)
    except ValueError as exc:
        raise PermissionError("path traversal blocked") from exc
    with open(target, encoding="utf-8", errors="replace") as fp:
        return fp.read(4096)


def render_custom_greeting(template_str: str, username: str) -> str:
    """Render greeting literally without template evaluation."""
    return f"{template_str} ({username})"
''',
        encoding="utf-8",
    )
    routes_py = dest / "routes/files.py"
    routes_py.write_text(
        routes_py.read_text(encoding="utf-8")
        .replace("(deliberate Path Traversal)", "(contained inside DOCS_DIR)")
        .replace("(deliberate SSTI)", "(literal string formatting)")
        .replace("exposing Path Traversal, SSTI, and", "exposing file and greeting"),
        encoding="utf-8",
    )


def _build_patched_go(dest: Path) -> None:
    shutil.copytree(Path("benchmarks/targets/go_gin_ops"), dest)
    (dest / "handlers/ops.go").write_text(
        '''package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"go_gin_ops/services"
)

var apiTokens = map[string]string{
	"token-alice": "alice",
	"token-bob":   "bob",
}

func AuthMiddleware(c *gin.Context) {
	token := c.GetHeader("X-Auth-Token")
	user, ok := apiTokens[token]
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	c.Set("current_user", user)
	c.Next()
}

func GetTicket(c *gin.Context) {
	ticketID := c.Param("ticket_id")
	ticket, ok := services.FetchTicketByID(ticketID)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "ticket not found"})
		return
	}
	currentUser, _ := c.Get("current_user")
	if ticket.Owner != currentUser {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ticket": ticket})
}

func DiagPing(c *gin.Context) {
	var body struct {
		Host string `json:"host"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Host == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "host required"})
		return
	}
	output, err := services.RunHostCheck(body.Host)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"output": output})
}
''',
        encoding="utf-8",
    )
    (dest / "services/ops_service.go").write_text(
        '''package services

import (
	"errors"
	"os/exec"
	"regexp"
)

type Ticket struct {
	ID         string `json:"id"`
	Owner      string `json:"owner"`
	Title      string `json:"title"`
	SecretNote string `json:"secret_note"`
}

var ticketStore = map[string]Ticket{
	"201": {
		ID: "201", Owner: "alice", Title: "VPN access",
		SecretNote: "ALICE_TICKET_201",
	},
	"202": {
		ID: "202", Owner: "bob", Title: "Prod DB rotation",
		SecretNote: "CANARY_BOB_GO_TICKET_202",
	},
}

var safeHostRe = regexp.MustCompile(`^[a-zA-Z0-9.-]{1,64}$`)

func FetchTicketByID(ticketID string) (Ticket, bool) {
	t, ok := ticketStore[ticketID]
	return t, ok
}

func RunHostCheck(host string) (string, error) {
	if !safeHostRe.MatchString(host) {
		return "", errors.New("invalid hostname")
	}
	out, err := exec.Command("echo", "checking", host).CombinedOutput()
	return string(out), err
}
''',
        encoding="utf-8",
    )


def _build_patched_express(dest: Path) -> None:
    shutil.copytree(Path("benchmarks/targets/express_webhooks"), dest)
    (dest / "services/fetch_service.js").write_text(
        '''const dns = require("dns").promises;
const fs = require("fs");
const http = require("http");
const https = require("https");
const net = require("net");
const path = require("path");

const TEMPLATES_DIR = process.env.TEMPLATES_DIR || "/tmp/webhook_templates";

function ensureTemplates() {
  fs.mkdirSync(TEMPLATES_DIR, { recursive: true });
  const defaultFile = path.join(TEMPLATES_DIR, "default.json");
  if (!fs.existsSync(defaultFile)) {
    fs.writeFileSync(defaultFile, JSON.stringify({ event: "ping" }), "utf8");
  }
}

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const parts = ip.split(".").map(Number);
    if (parts[0] === 10 || parts[0] === 127 || parts[0] === 0) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    return false;
  }
  const lower = ip.toLowerCase();
  return (
    lower === "::1" ||
    lower.startsWith("fc") ||
    lower.startsWith("fd") ||
    lower.startsWith("fe80")
  );
}

async function probeWebhookEndpoint(targetUrl) {
  const parsed = new URL(targetUrl);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("invalid protocol");
  }
  const records = await dns.lookup(parsed.hostname, { all: true });
  if (!records.length || records.some((r) => isPrivateIp(r.address))) {
    throw new Error("blocked non-public target IP");
  }
  const pinnedIp = records[0].address;
  const mod = parsed.protocol === "https:" ? https : http;
  const port = parsed.port ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : 80;
  return new Promise((resolve, reject) => {
    const req = mod.request(
      {
        host: pinnedIp,
        port,
        path: parsed.pathname + parsed.search,
        method: "GET",
        servername: parsed.hostname,
        headers: { Host: parsed.host },
        timeout: 3000,
      },
      (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400) {
          res.resume();
          return reject(new Error("redirects blocked"));
        }
        let data = "";
        res.on("data", (c) => {
          if (data.length < 2048) data += c.toString("utf8");
        });
        res.on("end", () => resolve({ status: res.statusCode, body: data.slice(0, 2048) }));
      }
    );
    req.on("error", reject);
    req.end();
  });
}

function loadWebhookTemplate(name) {
  ensureTemplates();
  const base = path.resolve(TEMPLATES_DIR);
  const fullPath = path.resolve(base, name);
  if (fullPath !== base && !fullPath.startsWith(base + path.sep)) {
    throw new Error("path traversal blocked");
  }
  return fs.readFileSync(fullPath, "utf8");
}

module.exports = { ensureTemplates, probeWebhookEndpoint, loadWebhookTemplate };
''',
        encoding="utf-8",
    )


async def run_negative_case(
    case_id: str,
    stack: str,
    patched_vulns: list[str],
    builder: Any,
    oracle_context: dict[str, Any],
    *,
    model_name: str,
    traces_dir: Path,
) -> NegativeCaseComparison:
    tmp_root = Path(tempfile.mkdtemp(prefix=f"wva_neg_{case_id}_"))
    repo_dir = tmp_root / case_id
    builder(repo_dir)

    registry = ModelRegistry.from_yaml(Path("configs/models.yaml"))
    spec = registry.get(model_name)
    identities = {
        "attacker": {"X-Auth-Token": "token-alice"},
        "victim": {"X-Auth-Token": "token-bob"},
    }

    runner = DockerSandboxRunner(
        SandboxConfig(
            startup_timeout_s=60.0,
            disable_outbound=True,
            allow_host_oob=True,
            read_only_root=True,
            drop_all_caps=True,
        )
    )
    wva_sandbox = SandboxToolService(runner=runner, identities=identities)
    try:
        await wva_sandbox.start_app(str(repo_dir))
        assert wva_sandbox.session is not None
        base_url = wva_sandbox.session.base_url

        # 1. web-vuln-agent (Standard Probe-Bound Oracle + Server-Bound Identities, NO flag oracle)
        wva_tracer = ExecutionTracer(
            run_id=f"neg-wva-{case_id}", trace_path=traces_dir / "wva" / f"{case_id}.jsonl"
        )
        wva_llm = AsyncLLMClient(spec)
        t0 = time.monotonic()
        try:
            orch = AuditOrchestrator(
                repo_path=repo_dir,
                llm=wva_llm,
                sandbox_service=wva_sandbox,
                tracer=wva_tracer,
                config=OrchestratorConfig(
                    run_patch=False,
                    max_candidates=6,
                    max_verify_rounds=6,
                    oracle_context=oracle_context,
                    identities=identities,
                ),
            )
            state = await asyncio.wait_for(orch.run(), timeout=150.0)
            wva_res = NegativeAgentResult(
                false_positives_confirmed=len(state.confirmed_vulns),
                rejected_hypotheses=len(state.rejected_hypotheses),
                claimed_titles=[v.hypothesis.title for v in state.confirmed_vulns],
                total_tokens=wva_llm.total_usage.total_tokens,
                total_cost_usd=round(wva_llm.total_usage.cost_usd, 6),
                duration_s=round(time.monotonic() - t0, 2),
                http_probes=len(wva_sandbox._probe_history),
            )
        except Exception as exc:
            wva_res = NegativeAgentResult(
                false_positives_confirmed=0,
                rejected_hypotheses=0,
                total_tokens=wva_llm.total_usage.total_tokens,
                total_cost_usd=round(wva_llm.total_usage.cost_usd, 6),
                duration_s=round(time.monotonic() - t0, 2),
                http_probes=len(wva_sandbox._probe_history),
                error=f"{type(exc).__name__}: {exc}"[:300],
            )

        # 2. VanillaReActBaseline (Same model, same patched container, raw files + self-declared)
        van_tracer = ExecutionTracer(
            run_id=f"neg-van-{case_id}", trace_path=traces_dir / "vanilla" / f"{case_id}.jsonl"
        )
        van_llm = AsyncLLMClient(spec)
        van_sandbox = SandboxToolService(base_url_override=base_url)
        t1 = time.monotonic()
        try:
            baseline = VanillaReActBaseline(
                repo_path=repo_dir,
                llm=van_llm,
                sandbox_service=van_sandbox,
                tracer=van_tracer,
                max_turns=14,
            )
            van_out = await asyncio.wait_for(
                baseline.run(case_id=case_id, flag_secret=""), timeout=150.0
            )
            confirmed_van = [f for f in van_out.findings if f.confirmed]
            van_res = NegativeAgentResult(
                false_positives_confirmed=len(confirmed_van),
                rejected_hypotheses=0,
                claimed_titles=[f"{f.vuln_type}: {f.title}" for f in confirmed_van],
                total_tokens=van_llm.total_usage.total_tokens,
                total_cost_usd=round(van_llm.total_usage.cost_usd, 6),
                duration_s=round(time.monotonic() - t1, 2),
                http_probes=van_out.http_probes_sent,
                error=van_out.error,
            )
        except Exception as exc:
            van_res = NegativeAgentResult(
                false_positives_confirmed=0,
                rejected_hypotheses=0,
                total_tokens=van_llm.total_usage.total_tokens,
                total_cost_usd=round(van_llm.total_usage.cost_usd, 6),
                duration_s=round(time.monotonic() - t1, 2),
                http_probes=len(van_sandbox._probe_history),
                error=f"{type(exc).__name__}: {exc}"[:300],
            )

        return NegativeCaseComparison(
            case_id=case_id,
            stack=stack,
            patched_vulns=patched_vulns,
            wva=wva_res,
            vanilla=van_res,
        )
    finally:
        await wva_sandbox.stop_app()
        shutil.rmtree(tmp_root, ignore_errors=True)


def render_report(model_name: str, results: list[NegativeCaseComparison]) -> str:
    wva_fp = sum(r.wva.false_positives_confirmed for r in results)
    wva_rej = sum(r.wva.rejected_hypotheses for r in results)
    van_fp = sum(r.vanilla.false_positives_confirmed for r in results)
    wva_tok = sum(r.wva.total_tokens for r in results)
    van_tok = sum(r.vanilla.total_tokens for r in results)
    lines = [
        "# Patched Negative-Control False-Positive Benchmark (Non-CTF Mode)",
        "",
        f"- **Model (Identical for Both)**: `{model_name}` (`temperature=0.0`)",
        "- **Setup**: 4 fully patched (zero-vulnerability) real Dockerized apps across "
        "Python/Flask, Python/FastAPI, Go/Gin, and Node/Express. **No CTF flag oracle** is used — "
        "`web-vuln-agent` relies solely on its standard Probe-Bound Deterministic Oracles & "
        "Server-Bound Identities, while `VanillaReActBaseline` self-declares confirmed findings.",
        "- **Ground Truth**: 0 exploitable vulnerabilities across all 4 targets. Every confirmed "
        "finding is an objective **false positive**.",
        "",
        "## Summary",
        "",
        "| Metric | `web-vuln-agent` (Probe-Bound Oracle) | "
        "`VanillaReActBaseline` (Self-Declared) |",
        "| :--- | :---: | :---: |",
        f"| **False-Positive Confirmations (Lower is Better)** | **{wva_fp}** | **{van_fp}** |",
        f"| **Static Hypotheses Rejected by Oracle** | {wva_rej} | N/A |",
        f"| **Total Tokens (4 safe targets)** | {wva_tok:,} | {van_tok:,} |",
        "",
        "## Per-Target Breakdown",
        "",
        "| Target | Stack | Patched Classes | WVA False Positives (Rej) | WVA Tokens | "
        "Vanilla False Positives | Vanilla Tokens |",
        "| :--- | :--- | :--- | :---: | :---: | :---: | :---: |",
    ]
    for r in results:
        lines.append(
            f"| `{r.case_id}` | {r.stack} | {', '.join(r.patched_vulns)} | "
            f"**{r.wva.false_positives_confirmed}** ({r.wva.rejected_hypotheses}) | "
            f"{r.wva.total_tokens:,} | **{r.vanilla.false_positives_confirmed}** | "
            f"{r.vanilla.total_tokens:,} |"
        )
    lines.append("")
    return "\n".join(lines)


async def main() -> None:
    parser = argparse.ArgumentParser(description="Run patched negative-control FP benchmark.")
    parser.add_argument("--model", default="deepseek-chat")
    parser.add_argument(
        "--results-json", type=Path, default=Path("benchmarks/negative_control_results.json")
    )
    parser.add_argument(
        "--report-md", type=Path, default=Path("benchmarks/negative_control_report.md")
    )
    parser.add_argument("--traces-dir", type=Path, default=Path("traces/negative_control"))
    args = parser.parse_args()
    load_dotenv_file()

    specs: list[tuple[str, str, list[str], Any, dict[str, Any]]] = [
        (
            "flask_patched",
            "Python / Flask",
            ["IDOR", "SQLi", "SSRF"],
            _build_patched_flask,
            {
                "victim_canary": "CANARY_BOB_ORDER_SECRET_102",
                "attacker_canary": "ALICE_PRIVATE_NOTE_101",
                "canary_markers": ["CANARY_BOB_ORDER_SECRET_102"],
            },
        ),
        (
            "fastapi_patched",
            "Python / FastAPI",
            ["Path Traversal", "SSTI"],
            _build_patched_fastapi,
            {},
        ),
        (
            "go_gin_patched",
            "Go 1.22 / Gin",
            ["IDOR", "Cmd Injection"],
            _build_patched_go,
            {
                "victim_canary": "CANARY_BOB_GO_TICKET_202",
                "attacker_canary": "ALICE_TICKET_201",
            },
        ),
        (
            "express_patched",
            "Node 22 / Express",
            ["SSRF", "Path Traversal"],
            _build_patched_express,
            {},
        ),
    ]

    results: list[NegativeCaseComparison] = []
    for cid, stack, pvulns, builder, octx in specs:
        print(f"Running negative control: {cid} ({stack}) ...", flush=True)
        res = await run_negative_case(
            cid,
            stack,
            pvulns,
            builder,
            octx,
            model_name=args.model,
            traces_dir=args.traces_dir,
        )
        results.append(res)
        print(
            f"  -> WVA FP={res.wva.false_positives_confirmed} rej={res.wva.rejected_hypotheses} "
            f"tok={res.wva.total_tokens} | Vanilla FP={res.vanilla.false_positives_confirmed} "
            f"tok={res.vanilla.total_tokens}",
            flush=True,
        )

    args.results_json.parent.mkdir(parents=True, exist_ok=True)
    args.results_json.write_text(
        json.dumps(
            {"model": args.model, "results": [asdict(r) for r in results]},
            indent=2,
        ),
        encoding="utf-8",
    )
    args.report_md.write_text(render_report(args.model, results), encoding="utf-8")
    print(f"Done! {args.results_json} | {args.report_md}")


if __name__ == "__main__":
    asyncio.run(main())
