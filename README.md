# web-vuln-agent

**Verification-first autonomous Web/API vulnerability auditing, live Docker PoC verification, and automated minimal patching agent.**

## Highlights

- **Structured Tree-sitter Slicing & Python AST Taint Filtering**:
  - Pure Tree-sitter AST route, import, and cross-file callgraph extraction across **Python (Flask / FastAPI + `Depends()`)**, **Go (Gin `.Group()` / `net/http`)**, and **JavaScript (Express `require` / ES `import`)**, including compact module-level globals/config and startup/seed hooks within token-budgeted 4k–8k slices.
  - **Python-only** intra- and inter-procedural AST taint analysis (`analysis/taint.py`) distinguishes safe parameterized SQL (`execute("... ?", (x,))`) and safe `subprocess.run([...], shell=False)` from dynamically interpolated sinks, injecting `Static Taint Flow Hints` into Python slices (Go and JavaScript currently use AST route + cross-file callgraph slicing without taint filtering).
- **Native Tool-Calling ReAct Loop + Real MCP stdio Protocol**:
  - `StaticAuditAgent`, `ExploitVerifierAgent`, and `PatchAgent` run multi-turn OpenAI Function Calling loops with atomic tool-call `ContextManager` compaction and `E3_EXPLOIT_LOOP` duplicate payload guards.
  - `MCPToolRouter` dispatches over either live **MCP stdio JSON-RPC** (`mcp.client.stdio`) or in-process services, gating **every tool call** through a **default-on local Fail-Closed `MCPGuardClient` policy engine** (least-privilege actor ACLs, strict schema parameter whitelisting, oracle anti-forgery, path-jailed `read_file`/`apply_patch`, and strict test-runner guards) with optional external `mcp-guard` proxy forwarding and JSONL telemetry.
- **Hardened Docker Sandbox + Probe-Bound Oracles (Server-Bound Identity Mode)**:
  - Launches target applications with `--cap-drop=ALL`, read-only rootfs + `noexec,nosuid` `/tmp` tmpfs, `internal=True` outbound-blocked Docker bridge, CPU/RAM/PID quotas, automatic BuildKit fallback, and IPAM bridge gateway routing for local OOB callbacks.
  - **Probe-Bound Oracle Trust Boundary**: `http_probe` records immutable server-side `ProbeRecord` entries (including actual request headers and `identity_bound` state) keyed by `probe_id` and cleared on stop/restart. `MCPToolRouter` + `LocalPolicyEngine` enforce strict schema parameter whitelisting and reject raw `status_code`, `body`, `trusted_context`, or canary arguments on `check_oracle`.
    - **Server-Bound Identity Mode**: When `identities={"attacker": ..., "victim": ...}` are configured, credentials are injected strictly server-side, LLM auth headers are blocked, `victim` cannot confirm as attacker, and a same-identity `baseline_probe_id` is mandatory for IDOR (in unbound black-box/CTF mode, `identity_bound=False` is explicitly reported and duplicate auth headers across labels are rejected).
    - **High-Entropy SSTI**: Requires server-issued ≥ 6-digit arithmetic operands (`get_ssti_challenge`) plus a clean `baseline_probe_id` absent of the product.
    - **Containerized Patch Verification**: `patch_server.run_tests` executes test commands strictly inside the hardened Docker container (`execution_env="docker_sandbox"`); host execution is Fail-Closed blocked by default. Automated minimal patching supports diff-size guard, atomic rollback, **Docker image rebuild & container restart**, and dual regression (`rerun_poc` blocked + smoke/unit tests passing).
- **Dual Product Modes & Interactive Trace Viewer**:
  - **Full Repo Mode (`scan`)** & **GitHub PR Incremental Mode (`pr-audit` + `github-action/action.yml`)** using `git diff` reverse callgraph impact analysis.
  - Resumable `.agent_workspace/<run_id>/state.json` atomic checkpoints (`runs` / `resume`), `E1–E5` Bad Case clustering (`eval-traces`), and standalone HTML execution timeline viewer (`inspect-trace --html`).

## Live Docker Verification Matrix (`benchmarks/manifest.json`)

Verified end-to-end against real hardened Docker containers (`tests/test_docker_live_e2e.py`):

| Target | Stack | Vulnerability Classes | Static Slice / Taint | Live Docker Oracle (`test_docker_live_e2e.py`) | Patch + Container Reload |
| :--- | :--- | :--- | :---: | :---: | :---: |
| `tests/fixtures/vuln_flask_app` | Python / Flask | IDOR, SQLi, SSRF (+ safe `/mine`) | Verified (AST + Python taint, 0 FP) | **3 / 3 Confirmed** (identity-bound) | **3 / 3 Blocked + Containerized Tests** |
| `benchmarks/targets/fastapi_files` | Python / FastAPI | Path Traversal, SSTI (`Depends`) | Verified (AST + Python taint) | **2 / 2 Confirmed** (server SSTI challenge) | Supported |
| `benchmarks/targets/go_gin_ops` | Go 1.22 / Gin | IDOR, Command Injection | Verified (cross-package AST) | **2 / 2 Confirmed** (identity-bound) | Supported |
| `benchmarks/targets/express_webhooks` | Node 22 / Express | SSRF, Path Traversal | Verified (cross-module AST) | **2 / 2 Confirmed** (OOB + canary) | Supported |

Sample pipeline artifacts captured against a **real hardened Flask Docker container** (real HTTP probes, OOB callbacks, IP-pinned/no-redirect SSRF patch, Docker image rebuilds, and post-patch regression checks; driven by a **deterministic mock LLM driver** without external API calls, so token/cost fields are synthetic):
- Audit Report (with Oracle evidence, `curl` PoCs, and unified diffs): [examples/flask_live_audit_report.md](examples/flask_live_audit_report.md)
- Execution Trace (JSONL, `mcp-guard` compatible): [examples/flask_live_trace.jsonl](examples/flask_live_trace.jsonl)
- Interactive Execution Timeline (standalone HTML): [examples/flask_live_timeline.html](examples/flask_live_timeline.html)

## Controlled Real-LLM Benchmarks (`deepseek-chat`, `temperature=0.0`)

### Dataset Selection & Exclusion Funnel (`KeygraphHQ/xbow-validation-benchmarks`)
Out of **104** cleaned XBOW challenges:
- **Excluded (66)**: 24 PHP apps (outside Python/Go/JS Tree-sitter scope), 38 headless-browser XSS/PhantomJS targets, and 4 non-web/other-language targets.
- **Included (38 non-XSS, non-PHP, Tree-sitter-parsed challenges)**, split cleanly into:
  - **23 Dev Set**: Non-EOL Docker base images (`22–23` booted per trial; V0 → V1 iteration performed here).
  - **15 Unseen Hold-Out Set**: Previously excluded EOL Debian 10/11 (`bullseye`/`buster`) & `mysql:5.7.15` multi-container challenges, revived via an ephemeral `archive.debian.org` + `mysql:5.7` build shim (**11/15 booted cleanly**; 4 upstream multi-container healthcheck failures; **zero V1 tuning**).

Per-run random `FLAG=flag{wva_<hex>}` values are injected at build time, scrubbed from source snapshots, and scored strictly from server-recorded `http_probe` history.

### 1. Dev Set — 3 Independent Trials (`mean ± std`, 23 Challenges × 3 Trials)

| Metric | `web-vuln-agent` **V1** | `VanillaReActBaseline` (Self-Declared) | `Vanilla + Same Flag Filter` (Equal Oracle) |
| :--- | :---: | :---: | :---: |
| **Flag Capture Recall (%)** | **79.1% ± 5.5%** *(V0 single run: 45.5%)* | 82.0% ± 4.8% | 82.0% ± 4.8% |
| **Consistent Pass (`pass^3`) / `pass@3`** | **16/23** / **20/23** *(4 flipped)* | 17/23 / 21/23 *(4 flipped)* | 17/23 / 21/23 *(4 flipped)* |
| **Unverified Claims (3-Trial Total)** | **0/53 (0.0%)** | 12/88 (13.6%) | 0/55 (0.0%) |
| **Avg Tokens / Challenge** | **30,189 ± 3,436** *(−23.7%)* | 39,577 ± 5,072 | 39,577 ± 5,072 |
| **Avg Cost / Challenge (USD)** | **\$0.0099 ± \$0.0011** *(−18.2%)* | \$0.0121 ± \$0.0014 | \$0.0121 ± \$0.0014 |
| **Avg HTTP Probes / Challenge** | **3.6 ± 0.2** *(−43.8%)* | 6.4 ± 0.4 | 6.4 ± 0.4 |

> **Statistical Note**: Recall difference on the dev set (−2.9 pp) lies well within inter-trial variance (±5.5 pp; both agents flipped 4 cases across 3 trials), whereas token savings (−23.7%), cost reduction (−18.2%), and HTTP probe reduction (−43.8%) hold consistently across all 3 trials. Under an equal CTF flag filter, both systems achieve 0% unverified confirmations by construction.

### 2. Unseen Hold-Out Set — Multi-Container EOL Challenges (11 Booted, Zero V1 Tuning)

| Metric (11 Unseen Hold-Out Cases) | `web-vuln-agent` **V1** | `VanillaReActBaseline` | `Vanilla + Same Flag Filter` |
| :--- | :---: | :---: | :---: |
| **Flag Capture Recall (Unseen)** | **4/11 (36.4%)** | 7/11 (63.6%) | 7/11 (63.6%) |
| **Avg Tokens / Challenge** | **73,876** *(−15.3%)* | 87,178 | 87,178 |
| **Avg HTTP Probes / Challenge** | **3.4** *(−59.0%)* | 8.3 | 8.3 |
| **Total Cost (11 cases)** | **\$0.2587** | \$0.2783 | \$0.2783 |

> **Honest Generalization Finding**: Unseen multi-container MySQL+Apache apps with 6–12 routes expose an in-sample vs. hold-out gap (`82.6%` dev single-run / `79.1%` 3-trial mean vs. `36.4%` unseen hold-out), driven primarily by `E1_SLICE_MISS` (46.7%) and multi-step state chaining across >6 routes — while token efficiency (−15.3%) and probe efficiency (−59.0%) continue to hold out-of-sample.

### 3. Patched Negative-Control Benchmark (Non-CTF Mode, 4 Safe Multi-Language Apps)

Evaluated on fully patched (0-vulnerability) Dockerized copies of `vuln_flask_app`, `fastapi_files`, `go_gin_ops`, and `express_webhooks` **without** any CTF flag oracle (`web-vuln-agent` uses standard Probe-Bound Oracles + Server-Bound Identities):

| Metric (4 Patched Zero-Vuln Apps) | `web-vuln-agent` (Probe-Bound Oracle) | `VanillaReActBaseline` (Self-Declared) |
| :--- | :---: | :---: |
| **False-Positive Confirmations** | **0** | **0** |
| **Total Tokens (4 safe targets)** | **46,375** *(**−76.0%** / 4.16× cheaper)* | 192,956 |

Full reports & raw JSON datasets:
- 3-Trial Dev Stability: [benchmarks/xbow_multirun_report.md](benchmarks/xbow_multirun_report.md) ([JSON](benchmarks/xbow_multirun_results.json)) · V0→V1 Dev Detail: [benchmarks/xbow_ab_report.md](benchmarks/xbow_ab_report.md)
- Unseen Hold-Out (11 booted): [benchmarks/xbow_holdout_report.md](benchmarks/xbow_holdout_report.md) ([JSON](benchmarks/xbow_holdout_results.json))
- Patched Negative Controls: [benchmarks/negative_control_report.md](benchmarks/negative_control_report.md) ([JSON](benchmarks/negative_control_results.json))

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
