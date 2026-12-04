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

    SA & EV & PA --> Guard["Default-On Local Policy + Optional mcp-guard Proxy<br/>(Fail-Closed ACL · Anti-Forgery · Path/Cmd Guards · JSONL Telemetry)"]
    Guard --> MCP["Standard MCP Tool Servers<br/>• code_server  • sandbox_server  • patch_server"]
    MCP --> Sandbox["Hardened Docker Sandbox + Probe-Bound Oracle<br/>(--cap-drop=ALL · Read-Only Root · Internal Net · Server Probe Registry)"]
    Sandbox --> Report["Markdown Report / GitHub PR Review / Eval Traces"]
```

## 2. Core Subsystems

### 2.1 Structured Context Engineering & AST Taint Filtering (`src/web_vuln_agent/analysis/`)
- **Pure Tree-sitter Multi-Language AST**: Uses `tree-sitter` grammars (`python`, `go`, `javascript`) with zero regex route matching to index functions, imports (Python absolute/relative, Go `import_spec` & package dirs, JS CommonJS `require` & ES `import`), route prefixes (`Blueprint`, `APIRouter`, Gin `.Group()`, Express `app.use()`), and FastAPI `Depends()` auth callables.
- **Python AST Taint & Safe Sink Filtering (`taint.py`, Python-only)**: Performs intra- and inter-procedural taint tracking along **Python** call slices (Go and JavaScript currently use pure Tree-sitter AST route + cross-file callgraph slicing without taint filtering), marking static parameterized SQL queries and `subprocess.run([...], shell=False)` as safe (`is_parameterized=True`) while attaching explicit `Static Taint Flow Hints` (`source -> path_vars -> sink`) to the top of the slice bundle.
- **Module-Aware Route-to-Sink Slicing**: BFS callgraph traversal (3–4 hops) extracts functions along the active call path across files, depth-0 auth decorators/dependencies, compact module-level globals/config, and app startup/seed hooks, folding unrelated sibling functions into one-line signatures within a strict token budget (default 6,000 tokens).
- **PR Incremental Impact (`diff_impact.py`)**: Parses `git diff` hunks to map modified lines to functions, intersecting them with route call slices so CI runs audit only affected endpoints.

### 2.2 Verification-First Sandbox & Deterministic Oracles (`src/web_vuln_agent/sandbox/`)
- **Container Hardening (`docker_runner.py`)**:
  - `--cap-drop=ALL` and `no-new-privileges:true`
  - Read-only root filesystem with size-capped `noexec,nosuid` `/tmp` tmpfs
  - Isolated internal bridge network (blocking outbound internet access)
  - Strict CPU quota, memory limit, PID limit, startup health check timeout, and guaranteed failure rollback cleanup
- **Probe-Bound Deterministic Oracles (`oracle.py` & `sandbox_server.py`)**:
  - Every `http_probe` stores an immutable server-side `ProbeRecord` (`probe_id`, request payload, recorded request headers, `identity_bound` flag, session name, status code, body, elapsed time) and clears history (plus rotates SSTI challenges) on `stop_app` / `restart_app` to block stale replays.
  - `check_oracle` NEVER accepts raw `status_code`, `body`, `baseline_body`, `elapsed_ms`, `trusted_context`, or pre-seeded canary secrets from LLM arguments — `MCPToolRouter` + `LocalPolicyEngine` enforce strict schema parameter whitelisting and reject any undeclared kwargs.
  - **IDOR / AuthZ (Server-Bound Identity Mode)**: When `identities={"attacker": ..., "victim": ...}` are configured in the harness, credentials are injected strictly server-side by identity name, LLM-supplied authentication headers (`Authorization`, `Cookie`, `X-Auth-Token`, `X-User`, etc.) are rejected, `session_name="victim"` cannot confirm as attacker, and a same-identity `baseline_probe_id` is mandatory. In unbound black-box/CTF mode (`identity_bound=False`), cross-session IDOR still requires a baseline probe and rejects identical authentication headers across distinct session labels.
  - **SQLi**: Requires differential trusted-canary extraction, baseline-absent DB error signature, or baseline-anchored timing delta.
  - **SSRF**: Requires an actual server-side TCP/HTTP callback received by `LocalOOBListener` (`oob_hit=True`; reflected echo alone is rejected).
  - **File Read / RCE**: Verified against per-session randomized `/tmp/canary_secret` (or harness-injected runtime `FLAG`).
  - **SSTI**: Requires a server-issued high-entropy arithmetic challenge (`get_ssti_challenge`, product ≥ 6 digits) + mandatory `baseline_probe_id`, verifying the expression appeared in the recorded outgoing request, the product was absent from both the request and baseline response, and appeared evaluated in the target response without the raw expression.

### 2.3 MCP Tool Servers, Live stdio Client & Default-On `MCPGuardClient` (`src/web_vuln_agent/mcp_servers/`)
All agent capabilities are exposed via official `mcp.server.MCPServer` instances and invoked through `MCPToolRouter`:
- `code_server`: `list_routes`, `get_slice`, `read_symbol`, `list_files`, `read_file` (path-jailed, blocking `.git`/`.env`)
- `sandbox_server`: `start_app`, `stop_app`, `restart_app`, `start_oob_listener`, `get_ssti_challenge`, `http_probe` (with server-bound identity injection, Cookie Jars, redirect tracing, and immutable `probe_id` registry), `check_oracle` (probe-ID-only)
- `patch_server`: `apply_patch` (workspace containment & diff-size guard), `revert_patch`, `run_tests` (**executes inside the hardened Docker sandbox container**; host execution is Fail-Closed blocked by default), `rerun_poc`
- `client.py`: `MCPStdioClient` (real `mcp.client.stdio` JSON-RPC subprocess transport) + `MCPToolRouter` (OpenAI function-calling schema generation + strict parameter whitelisting).
- `guard_proxy.py`: **Default-on** Fail-Closed `MCPGuardClient` with built-in `LocalPolicyEngine` (least-privilege actor-to-tool ACL, schema parameter whitelist, oracle anti-forgery key blocker, relative-only `http_probe` path guard, `read_file`/`apply_patch` path & size guards, and strict test-runner allowlist), optionally layered with an external `mcp-guard` HTTP proxy (`MCP_GUARD_PROXY_URL`). Emits uniform JSONL trace telemetry inspectable via `web-vuln-agent inspect-trace --html`.

### 2.4 Resumable Long-Task Harness (`src/web_vuln_agent/harness/`)
- **State Machine**: `RECON → STATIC_AUDIT → DYNAMIC_VERIFY → PATCH_AND_REGRESS → COMPLETED`
- **Atomic Checkpointing (`checkpoint.py`)**: Persists `.agent_workspace/<run_id>/state.json` via write-temp + `os.replace` on every stage and item completion; `web-vuln-agent resume <run_id>` skips already-processed targets cleanly.
- **Context Compaction (`context_manager.py`)**: Maintains `.agent_workspace/<run_id>/notes.md` and compresses histories exceeding 16k tokens or 12 turns down to `[system_prompt, notes_summary, last_3_atomic_turn_groups]` (never splitting `assistant(tool_calls)` from `role: "tool"` responses).

### 2.5 Quantitative Evaluation & Bad-Case Taxonomy (`eval/`)
- `run_xbow_ab_eval.py`, `vanilla_baseline.py`, `xbow_compose_runner.py`, & `aggregate_multirun.py`: Controlled head-to-head real-LLM A/B benchmark harness against cleaned `KeygraphHQ/xbow-validation-benchmarks` (dev subset, unseen EOL hold-out subset, multi-trial `mean ± std` aggregation, and equal-oracle comparison).
- `run_negative_control_eval.py`: Non-CTF false-positive benchmark on 4 fully patched (zero-vulnerability) multi-language Docker apps (Flask, FastAPI, Go/Gin, Node/Express).
- `manifest_runner.py` & `cost_benchmark.py`: Local Docker manifest suite runner and multi-model USD/CNY cost comparison.
- `badcase_analyzer.py`: Clusters JSONL traces into five actionable categories (`E1_SLICE_MISS`, `E2_ENV_BOOT_FAIL`, `E3_EXPLOIT_LOOP`, `E4_FALSE_POSITIVE`, `E5_PATCH_REGRESSION`) to drive targeted engineering iterations.
