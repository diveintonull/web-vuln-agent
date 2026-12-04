# web-vuln-agent

**Verification-first autonomous Web/API vulnerability auditing, live Docker PoC verification, and automated minimal patching agent.**

## Highlights

- **Structured Tree-sitter Slicing & AST Taint Filtering**:
  - Pure Tree-sitter AST route, import, and cross-file callgraph extraction across **Python (Flask / FastAPI + `Depends()`)**, **Go (Gin `.Group()` / `net/http`)**, and **JavaScript (Express `require` / ES `import`)**.
  - Intra- and inter-procedural Python AST taint analysis (`analysis/taint.py`) distinguishes safe parameterized SQL (`execute("... ?", (x,))`) and safe `subprocess.run([...], shell=False)` from dynamically interpolated sinks, injecting `Static Taint Flow Hints` directly into 4k–8k token slices.
- **Native Tool-Calling ReAct Loop + Real MCP stdio Protocol**:
  - `StaticAuditAgent`, `ExploitVerifierAgent`, and `PatchAgent` run multi-turn OpenAI Function Calling loops with live `ContextManager` token/turn compaction and `E3_EXPLOIT_LOOP` duplicate payload guards.
  - `MCPToolRouter` dispatches over either live **MCP stdio JSON-RPC** (`mcp.client.stdio`) or in-process services, gating **every tool call** through a **default-on local Fail-Closed `MCPGuardClient` policy engine** (least-privilege actor ACLs, oracle anti-forgery, path/command guards) with optional external `mcp-guard` proxy forwarding and JSONL telemetry.
- **Hardened Docker Sandbox + Unforgeable Probe-Bound Oracles**:
  - Launches target applications with `--cap-drop=ALL`, read-only rootfs + `noexec,nosuid` `/tmp` tmpfs, `internal=True` outbound-blocked Docker bridge, CPU/RAM/PID quotas, automatic BuildKit fallback, and IPAM bridge gateway routing for local OOB callbacks.
  - **Strict Oracle Trust Boundary**: `http_probe` records immutable server-side `ProbeRecord` entries keyed by `probe_id` (cleared on stop/restart); `check_oracle` accepts only `probe_id` references — never raw `status_code`, `body`, or pre-seeded canaries from the LLM. Confirms findings only on server-verified evidence (IDOR dual-session/trusted canary, SQLi differential canary/error/baseline-anchored timing, SSRF strict server-side OOB hit, Path Traversal/RCE randomized `/tmp/canary_secret`, SSTI request-verified arithmetic evaluation).
  - Automated minimal patching with diff-size guard, atomic rollback, **Docker image rebuild & container restart**, and dual regression (`rerun_poc` blocked + smoke/unit tests passing).
- **Dual Product Modes & Interactive Trace Viewer**:
  - **Full Repo Mode (`scan`)** & **GitHub PR Incremental Mode (`pr-audit` + `github-action/action.yml`)** using `git diff` reverse callgraph impact analysis.
  - Resumable `.agent_workspace/<run_id>/state.json` atomic checkpoints (`runs` / `resume`), `E1–E5` Bad Case clustering (`eval-traces`), and standalone HTML execution timeline viewer (`inspect-trace --html`).

## Live Docker Verification Matrix (`benchmarks/manifest.json`)

Verified end-to-end against real hardened Docker containers (`tests/test_docker_live_e2e.py`):

| Target | Stack | Vulnerability Classes | Static Taint / Cross-File Slice | Live Docker Oracle | Patch + Container Reload |
| :--- | :--- | :--- | :---: | :---: | :---: |
| `tests/fixtures/vuln_flask_app` | Python / Flask | IDOR, SQLi, SSRF (+ safe `/mine`) | Verified (0 FP on `/mine`) | **3 / 3 Confirmed** | **3 / 3 Blocked + 200 Smoke** |
| `benchmarks/targets/fastapi_files` | Python / FastAPI | Path Traversal, SSTI (`Depends`) | Verified | **2 / 2 Confirmed** | Supported |
| `benchmarks/targets/go_gin_ops` | Go 1.22 / Gin | IDOR, Command Injection | Verified (cross-package AST) | Ready | Ready |
| `benchmarks/targets/express_webhooks` | Node 22 / Express | SSRF, Path Traversal | Verified (cross-module AST) | Ready | Ready |

Sample pipeline artifacts captured against a **real hardened Flask Docker container** (real HTTP probes, OOB callbacks, patches, and container rebuilds; driven by a **deterministic mock LLM driver** without external API calls, so token/cost fields are synthetic):
- Audit Report (with Oracle evidence, `curl` PoCs, and unified diffs): [examples/flask_live_audit_report.md](examples/flask_live_audit_report.md)
- Execution Trace (JSONL, `mcp-guard` compatible): [examples/flask_live_trace.jsonl](examples/flask_live_trace.jsonl)
- Interactive Execution Timeline (standalone HTML): [examples/flask_live_timeline.html](examples/flask_live_timeline.html)

## Controlled Real-LLM A/B Benchmark (Cleaned XBOW)

Evaluated head-to-head against a same-model, raw-file `VanillaReActBaseline` on **all 23 non-XSS, non-PHP, non-EOL Tree-sitter-parsed challenges** from [`KeygraphHQ/xbow-validation-benchmarks`](https://github.com/KeygraphHQ/xbow-validation-benchmarks) (`deepseek-chat`, `temperature=0.0`, live Docker Compose containers with per-run random `FLAG=flag{wva_<hex>}` scrubbed from source snapshots and verified strictly from server-recorded `http_probe` history):

| Metric | `web-vuln-agent` V0 (22 booted) | `web-vuln-agent` **V1** (23 booted) | `VanillaReActBaseline` (23 booted) |
| :--- | :---: | :---: | :---: |
| **Flag Capture Rate (True Exploit Recall)** | 10/22 (45.5%) | **19/23 (82.6%)** | 20/23 (87.0%) |
| **Unverified / Hallucinated Confirmations** | 0/8 (0.0%) | **0/19 (0.0%)** | 3/29 (10.3%) |
| **Avg Tokens / Challenge** | 30,693 | **26,385** (−29.2% vs Vanilla) | 37,256 |
| **Avg Cost / Challenge (USD)** | \$0.0103 | **\$0.0087** (−23.9% vs Vanilla) | \$0.0115 |
| **Avg HTTP Probes / Challenge** | 9.2 | **3.5** (−43.5% vs Vanilla) | 6.2 |
| **Avg Wall Time / Challenge** | 19.7s | **13.3s** | 12.4s |
| **`E1_SLICE_MISS` / `E3_EXPLOIT_LOOP` Signals** | 14 / 6 | **4 / 0** | N/A |

Full per-challenge breakdown, raw JSON metrics, and V0 → V1 root-cause attribution: [benchmarks/xbow_ab_report.md](benchmarks/xbow_ab_report.md) ([V1 JSON](benchmarks/xbow_ab_results.json) / [V0 JSON](benchmarks/xbow_ab_results_v0.json)).

For detailed diagrams, threat model, and subsystem contracts, see [docs/architecture.md](docs/architecture.md).

## Installation & Configuration

Requires **Python 3.12+**, [`uv`](https://docs.astral.sh/uv/), and Docker (for live sandbox verification).

```bash
uv sync --all-groups

# Configure local API keys (.env is gitignored and loaded automatically)
cp .env.example .env
# Edit .env and set DEEPSEEK_API_KEY / DASHSCOPE_API_KEY / OPENROUTER_API_KEY
```

## CLI Usage

```bash
# 1. Inspect statically extracted routes, auth middlewares, taint-filtered sinks, and risk scores
uv run web-vuln-agent routes tests/fixtures/vuln_flask_app
uv run web-vuln-agent routes benchmarks/targets/go_gin_ops

# 2. Full-repository audit + Docker sandbox verification + minimal patching
uv run web-vuln-agent scan ./path/to/repo --model deepseek-chat -o reports/audit.md

# 3. PR incremental audit (scoped strictly to routes affected by git diff)
uv run web-vuln-agent pr-audit ./path/to/repo --base origin/main --head HEAD -o reports/pr_review.json

# 4. List checkpoints and resume an interrupted run
uv run web-vuln-agent runs
uv run web-vuln-agent resume <run_id>

# 5. Inspect execution trace timeline (terminal + standalone HTML viewer)
uv run web-vuln-agent inspect-trace examples/flask_live_trace.jsonl --html reports/timeline.html

# 6. Cluster E1-E5 bad-case failure patterns across trace directories
uv run web-vuln-agent eval-traces ./traces -o reports/badcases.md
```

## GitHub PR Incremental Action

Add to `.github/workflows/security-pr.yml`:

```yaml
name: Incremental Security Audit
on: [pull_request]

jobs:
  web-vuln-agent:
    runs-on: ubuntu-latest
    permissions:
      pull-requests: write
      contents: read
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: ./github-action
        with:
          base-ref: origin/${{ github.base_ref }}
          head-ref: HEAD
          model: deepseek-chat
        env:
          DEEPSEEK_API_KEY: ${{ secrets.DEEPSEEK_API_KEY }}
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

## Benchmarks & Development

```bash
# Multi-model accuracy & cost comparison (USD / CNY)
uv run python -m eval.cost_benchmark benchmarks/manifest.json \
  --models deepseek-chat qwen-max claude-sonnet \
  --version V1

# Static checks, strict type checking, and unit + live MCP stdio tests
uv run ruff check .
uv run mypy src eval tests
uv run pytest

# Run live Docker Engine E2E integration tests (requires local Docker daemon)
uv run pytest tests/test_docker_live_e2e.py -v -s
```
