# web-vuln-agent

Verification-first autonomous Web/API vulnerability auditing, sandbox PoC verification, and automated minimal patching agent.

## Key Capabilities

- **Structured Tree-sitter Slicing**: Extracts `Route → Handler → Service → Sink` call chains across **Python (Flask / FastAPI)**, **Go (Gin / `net/http`)**, and **JavaScript (Express)**, folding unrelated code to keep LLM context compact (4k–8k tokens).
- **Verification-First Anti-Hallucination Loop**: Launches targets inside a hardened Docker sandbox (`--cap-drop=ALL`, read-only rootfs, internal isolated network, resource quotas) and promotes findings to `Confirmed` only when a **Deterministic Oracle** (IDOR dual-session canary, SQLi differential canary/error/timing, SSRF local OOB callback, file/RCE secret canary, SSTI evaluation) succeeds.
- **Automated Minimal Patch & Dual Regression**: Generates surgical patches with diff-size guards and atomic rollback, verifying both ① PoC blocked (`rerun_poc`) and ② unit/smoke tests passing (`run_tests`).
- **Two Product Modes**:
  1. **Full Repo Mode (`scan`)**: Full attack-surface recon, verification, patching, and structured Markdown audit report with `curl` PoCs and unified diffs.
  2. **GitHub PR Incremental Mode (`pr-audit` & `github-action/action.yml`)**: Computes reverse callgraph impact from `git diff` to audit only affected routes and output inline GitHub PR review comments.
- **Resumable Harness & MCP Ecosystem**: Atomic `.agent_workspace/<run_id>/state.json` checkpoints (`resume`), workspace notes + token/turn context compaction, 3 standard MCP servers (`code_server`, `sandbox_server`, `patch_server`), and optional fail-closed `mcp-guard` proxy integration.
- **Benchmarking & Bad-Case Attribution (`eval/`)**: XBOW / CVE-Bench adapters, multi-model accuracy/cost comparison (`configs/models.yaml`), and automated `E1–E5` JSONL trace clustering (`eval-traces`).

For detailed system diagrams and threat model, see [docs/architecture.md](docs/architecture.md).

## Installation & Configuration

Requires **Python 3.12+**, [`uv`](https://docs.astral.sh/uv/), and Docker (for live sandbox verification).

```bash
uv sync --all-groups

# Configure local API keys (never committed; .env is gitignored)
cp .env.example .env
# Edit .env and set DEEPSEEK_API_KEY / DASHSCOPE_API_KEY / OPENROUTER_API_KEY
```

## CLI Usage

```bash
# 1. Inspect statically extracted routes, auth middlewares, sinks, and risk scores
uv run web-vuln-agent routes tests/fixtures/vuln_flask_app

# 2. Full-repository audit + sandbox verification + minimal patching
uv run web-vuln-agent scan ./path/to/repo --model deepseek-chat -o reports/audit.md

# 3. PR incremental audit (scoped strictly to routes affected by git diff)
uv run web-vuln-agent pr-audit ./path/to/repo --base origin/main --head HEAD -o reports/pr_review.json

# 4. List checkpoints and resume an interrupted run
uv run web-vuln-agent runs
uv run web-vuln-agent resume <run_id>

# 5. Cluster E1-E5 bad-case failure patterns from JSONL execution traces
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

## Running Benchmarks & Cost Comparison

```bash
# Compare multiple models configured in configs/models.yaml against an XBOW manifest
uv run python -m eval.cost_benchmark path/to/xbow_manifest.json \
  --models deepseek-chat qwen-max claude-sonnet \
  --version V1
```

## Development & Verification

```bash
uv run ruff check .
uv run mypy src eval tests
uv run pytest
```
