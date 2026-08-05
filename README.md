# web-vuln-agent

Verification-first Web/API vulnerability auditing and automated patching agent.

## Architecture (v0.1.0-mvp)

```text
Target Repo
   │
   ▼
Tree-sitter Static Index & Route-to-Sink Slicer (Python Flask / FastAPI)
   │
   ▼
AuditOrchestrator State Machine (RECON -> STATIC_AUDIT -> DYNAMIC_VERIFY -> PATCH_AND_REGRESS)
   ├── StaticAuditAgent      (loads configs/skills/*.md + code_server slices)
   ├── ExploitVerifierAgent  (proves exploitability via sandbox_server + DeterministicOracle)
   └── PatchAgent            (generates minimal patch + PoC block & test regression)
   │
   ▼
MCP Tool Servers (code_server / sandbox_server / patch_server) + Hardened Docker Sandbox
   │
   ▼
Markdown Audit Report (PoC + Unified Diff) + JSONL Execution Trace
```

## Quickstart

```bash
uv sync --all-groups

# Inspect statically extracted attack surface and risk scores
uv run web-vuln-agent routes tests/fixtures/vuln_flask_app

# Run full audit against a repository (requires API key matching configs/models.yaml)
export DEEPSEEK_API_KEY=sk-...
uv run web-vuln-agent scan ./path/to/repo --model deepseek-chat -o reports/audit.md
```

## MCP Tool Servers

Each capability is exposed as a standalone MCP server:
- `code_server`: `list_routes`, `get_slice`, `read_symbol`
- `sandbox_server`: `start_app`, `stop_app`, `start_oob_listener`, `http_probe`, `check_oracle`
- `patch_server`: `apply_patch`, `revert_patch`, `run_tests`, `rerun_poc`

## Development

```bash
uv run ruff check .
uv run mypy src tests
uv run pytest
```
