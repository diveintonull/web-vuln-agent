# Architecture & Design Overview

`web-vuln-agent` is a **verification-first** autonomous Web/API vulnerability auditing and patching agent. Rather than reporting unverified static alerts or naive LLM guesses, every suspected vulnerability must pass a deterministic runtime oracle inside an isolated Docker sandbox before being confirmed and patched.

## 1. System Data Flow

```mermaid
flowchart TD
    Target["Target Repo / GitHub PR Diff"] --> Index["Tree-sitter Multi-Language Indexer<br/>(Python Flask/FastAPI · Go Gin/net-http · JS Express)"]
    Index --> Slicer["Route → Handler → Service → Sink Slicer<br/>(Token-budgeted, folding unrelated siblings)"]
    Slicer --> Planner["AuditOrchestrator State Machine<br/>(Atomic state.json Checkpoints + notes.md Compaction)"]

    Planner --> SA["StaticAuditAgent<br/>(Dynamic configs/skills/*.md)"]
    Planner --> EV["ExploitVerifierAgent<br/>(Multi-step Cookie Jar + E3 Loop Guard)"]
    Planner --> PA["PatchAgent<br/>(Diff-Size Guard + Atomic Rollback)"]

    SA & EV & PA --> Guard["Optional mcp-guard Proxy Bridge<br/>(Fail-Closed Policy + JSONL Telemetry)"]
    Guard --> MCP["Standard MCP Tool Servers<br/>• code_server  • sandbox_server  • patch_server"]
    MCP --> Sandbox["Hardened Docker Sandbox + DeterministicOracle<br/>(--cap-drop=ALL · Read-Only Root · Internal Net · Local OOB)"]
    Sandbox --> Report["Markdown Report / GitHub PR Review / Eval Traces"]
```

## 2. Core Subsystems

### 2.1 Structured Context Engineering & AST Taint Filtering (`src/web_vuln_agent/analysis/`)
- **Pure Tree-sitter Multi-Language AST**: Uses `tree-sitter` grammars (`python`, `go`, `javascript`) with zero regex route matching to index functions, imports (Python absolute/relative, Go `import_spec` & package dirs, JS CommonJS `require` & ES `import`), route prefixes (`Blueprint`, `APIRouter`, Gin `.Group()`, Express `app.use()`), and FastAPI `Depends()` auth callables.
- **AST Taint & Safe Sink Filtering (`taint.py`)**: Performs intra- and inter-procedural taint tracking along each Python call slice, marking static parameterized SQL queries and `subprocess.run([...], shell=False)` as safe (`is_parameterized=True`) while attaching explicit `Static Taint Flow Hints` (`source -> path_vars -> sink`) to the top of the slice bundle.
- **Route-to-Sink Slicing**: BFS callgraph traversal (3–4 hops) extracts only functions along the active call path across files plus depth-0 auth decorators/dependencies, folding unrelated sibling functions into one-line signatures and enforcing a strict token budget (default 6,000 tokens).
- **PR Incremental Impact (`diff_impact.py`)**: Parses `git diff` hunks to map modified lines to functions, intersecting them with route call slices so CI runs audit only affected endpoints.

### 2.2 Verification-First Sandbox & Deterministic Oracles (`src/web_vuln_agent/sandbox/`)
- **Container Hardening (`docker_runner.py`)**:
  - `--cap-drop=ALL` and `no-new-privileges:true`
  - Read-only root filesystem with size-capped `noexec,nosuid` `/tmp` tmpfs
  - Isolated internal bridge network (blocking outbound internet access)
  - Strict CPU quota, memory limit, PID limit, startup health check timeout, and guaranteed failure rollback cleanup
- **Anti-Hallucination Oracles (`oracle.py`)**:
  - **IDOR / AuthZ**: Requires HTTP 2xx containing victim account canary (distinct from attacker canary).
  - **SQLi**: Requires differential canary extraction, baseline-absent DB error signature, or deterministic time delta.
  - **SSRF**: Verified via in-process `LocalOOBListener` callback receipt or canary echo.
  - **File Read / RCE**: Verified against per-session randomized `/tmp/canary_secret`.
  - **SSTI**: Verified when evaluated result appears without raw template syntax.

### 2.3 MCP Tool Servers, Live stdio Client & `mcp-guard` Bridge (`src/web_vuln_agent/mcp_servers/`)
All agent capabilities are exposed via official `mcp.server.MCPServer` instances and invoked through `MCPToolRouter`:
- `code_server`: `list_routes`, `get_slice`, `read_symbol`
- `sandbox_server`: `start_app`, `stop_app`, `restart_app`, `start_oob_listener`, `http_probe` (with per-session Cookie Jars & redirect tracing), `check_oracle`
- `patch_server`: `apply_patch` (workspace containment guard), `revert_patch`, `run_tests`, `rerun_poc`
- `client.py`: `MCPStdioClient` (real `mcp.client.stdio` JSON-RPC subprocess transport) + `MCPToolRouter` (OpenAI function-calling schema generation + per-subagent allowlists).
- `guard_proxy.py`: Mandatory fail-closed `MCPGuardClient` gating every tool call and emitting uniform JSONL trace telemetry (inspectable via `web-vuln-agent inspect-trace --html`).

### 2.4 Resumable Long-Task Harness (`src/web_vuln_agent/harness/`)
- **State Machine**: `RECON → STATIC_AUDIT → DYNAMIC_VERIFY → PATCH_AND_REGRESS → COMPLETED`
- **Atomic Checkpointing (`checkpoint.py`)**: Persists `.agent_workspace/<run_id>/state.json` via write-temp + `os.replace` on every stage and item completion; `web-vuln-agent resume <run_id>` skips already-processed targets cleanly.
- **Context Compaction (`context_manager.py`)**: Maintains `.agent_workspace/<run_id>/notes.md` and compresses histories exceeding 16k tokens or 12 turns down to `[system_prompt, notes_summary, last_3_turns]`.

### 2.5 Quantitative Evaluation & Bad-Case Taxonomy (`eval/`)
- `xbow_adapter.py` & `cvebench_adapter.py`: Run benchmark manifests and compute detection recall, false-positive rate, patch verification rate, and per-case token/cost metrics.
- `badcase_analyzer.py`: Clusters JSONL traces into five actionable categories (`E1_SLICE_MISS`, `E2_ENV_BOOT_FAIL`, `E3_EXPLOIT_LOOP`, `E4_FALSE_POSITIVE`, `E5_PATCH_REGRESSION`) to drive targeted engineering iterations.
- `cost_benchmark.py`: Compares multiple OpenAI-compatible models from `configs/models.yaml` in both USD and CNY.
