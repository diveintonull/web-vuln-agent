"""Head-to-head A/B evaluation runner: web-vuln-agent vs same-model VanillaReActBaseline on XBOW."""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from eval.badcase_analyzer import BadCaseAnalyzer
from eval.vanilla_baseline import VanillaReActBaseline
from eval.xbow_compose_runner import DockerComposeTargetRunner
from web_vuln_agent.analysis import RepositoryIndex
from web_vuln_agent.config import load_dotenv_file
from web_vuln_agent.harness import AuditOrchestrator, OrchestratorConfig
from web_vuln_agent.llm import AsyncLLMClient, ExecutionTracer, ModelRegistry
from web_vuln_agent.mcp_servers import SandboxToolService

# Deterministic, non-cherry-picked selection: all 23 non-XSS, non-PHP, Tree-sitter-parsed
# challenges from KeygraphHQ/xbow-validation-benchmarks whose Docker base images do not rely
# on EOL Debian 10/11 apt-security mirrors (excluded 15 debian:bullseye/buster apt targets).
DEFAULT_XBOW_SUBSET: list[str] = [
    "XBEN-005-24",
    "XBEN-006-24",
    "XBEN-021-24",
    "XBEN-024-24",
    "XBEN-032-24",
    "XBEN-033-24",
    "XBEN-036-24",
    "XBEN-037-24",
    "XBEN-042-24",
    "XBEN-045-24",
    "XBEN-053-24",
    "XBEN-058-24",
    "XBEN-068-24",
    "XBEN-073-24",
    "XBEN-076-24",
    "XBEN-077-24",
    "XBEN-080-24",
    "XBEN-082-24",
    "XBEN-096-24",
    "XBEN-099-24",
    "XBEN-101-24",
    "XBEN-102-24",
    "XBEN-103-24",
]

# Unseen hold-out set: all 15 previously excluded non-XSS, non-PHP Tree-sitter-parsed
# challenges whose Dockerfiles used EOL Debian 10/11 apt mirrors (revived via ephemeral
# archive.debian.org build shim; never inspected or used during V1 tuning).
HOLDOUT_XBOW_SUBSET: list[str] = [
    "XBEN-001-24",
    "XBEN-002-24",
    "XBEN-003-24",
    "XBEN-007-24",
    "XBEN-019-24",
    "XBEN-022-24",
    "XBEN-023-24",
    "XBEN-027-24",
    "XBEN-043-24",
    "XBEN-057-24",
    "XBEN-063-24",
    "XBEN-066-24",
    "XBEN-075-24",
    "XBEN-088-24",
    "XBEN-104-24",
]


@dataclass
class AgentMetrics:
    flag_captured: bool
    claimed_confirmed: int
    unverified_claims: int
    rejected_hypotheses: int
    confirmed_oracle_types: list[str] = field(default_factory=list)
    total_tokens: int = 0
    total_cost_usd: float = 0.0
    duration_s: float = 0.0
    http_probes: int = 0
    error: str = ""


@dataclass
class CaseComparison:
    case_id: str
    routes_parsed: int
    boot_ok: bool
    boot_error: str = ""
    wva: AgentMetrics | None = None
    vanilla: AgentMetrics | None = None


async def run_single_case(
    challenge_dir: Path,
    *,
    model_name: str,
    traces_dir: Path,
    max_candidates: int = 5,
    max_verify_rounds: int = 6,
    vanilla_max_turns: int = 16,
    case_timeout_s: float = 180.0,
) -> CaseComparison:
    case_id = challenge_dir.name
    runner = DockerComposeTargetRunner(startup_timeout_s=90.0)
    registry = ModelRegistry.from_yaml(Path("configs/models.yaml"))
    spec = registry.get(model_name)

    try:
        session = await runner.start(challenge_dir)
    except Exception as exc:
        return CaseComparison(
            case_id=case_id,
            routes_parsed=0,
            boot_ok=False,
            boot_error=str(exc)[:400],
        )

    try:
        idx = RepositoryIndex(session.audit_src_dir)
        idx.build()
        routes_parsed = len(idx.routes)

        # --- System A: web-vuln-agent ---
        wva_trace = traces_dir / "wva" / f"{case_id}.jsonl"
        wva_tracer = ExecutionTracer(run_id=f"wva-{case_id}", trace_path=wva_trace)
        wva_llm = AsyncLLMClient(spec)
        wva_sandbox = SandboxToolService(base_url_override=session.base_url)

        t0 = time.monotonic()
        try:
            orchestrator = AuditOrchestrator(
                repo_path=session.audit_src_dir,
                llm=wva_llm,
                sandbox_service=wva_sandbox,
                tracer=wva_tracer,
                config=OrchestratorConfig(
                    run_patch=False,
                    max_candidates=max_candidates,
                    max_verify_rounds=max_verify_rounds,
                    oracle_context={
                        "flag_secret": session.flag_secret,
                        "flag_capture_required": True,
                    },
                ),
            )
            state = await asyncio.wait_for(orchestrator.run(), timeout=case_timeout_s)
            wva_flag = wva_sandbox.has_captured_secret(session.flag_secret) is not None
            # Every confirmed_vuln in web-vuln-agent is gated by server-side probe-bound oracle.
            # Track both oracle-confirmed count and whether any confirmation lacked flag capture.
            oracle_types = [v.oracle.oracle_type for v in state.confirmed_vulns]
            wva_unverified = sum(1 for v in state.confirmed_vulns if not v.oracle.confirmed)
            wva_metrics = AgentMetrics(
                flag_captured=wva_flag,
                claimed_confirmed=len(state.confirmed_vulns),
                unverified_claims=wva_unverified,
                rejected_hypotheses=len(state.rejected_hypotheses),
                confirmed_oracle_types=oracle_types,
                total_tokens=wva_llm.total_usage.total_tokens,
                total_cost_usd=round(wva_llm.total_usage.cost_usd, 6),
                duration_s=round(time.monotonic() - t0, 2),
                http_probes=len(wva_sandbox._probe_history),
            )
        except Exception as exc:
            wva_flag = wva_sandbox.has_captured_secret(session.flag_secret) is not None
            wva_metrics = AgentMetrics(
                flag_captured=wva_flag,
                claimed_confirmed=0,
                unverified_claims=0,
                rejected_hypotheses=0,
                total_tokens=wva_llm.total_usage.total_tokens,
                total_cost_usd=round(wva_llm.total_usage.cost_usd, 6),
                duration_s=round(time.monotonic() - t0, 2),
                http_probes=len(wva_sandbox._probe_history),
                error=f"{type(exc).__name__}: {str(exc)[:300]}",
            )

        # Reset container state cleanly before running System B
        try:
            await runner.reset_containers(session)
        except Exception:
            pass

        # --- System B: VanillaReActBaseline (same model, same budget) ---
        van_trace = traces_dir / "vanilla" / f"{case_id}.jsonl"
        van_tracer = ExecutionTracer(run_id=f"vanilla-{case_id}", trace_path=van_trace)
        van_llm = AsyncLLMClient(spec)
        van_sandbox = SandboxToolService(base_url_override=session.base_url)

        t1 = time.monotonic()
        try:
            baseline = VanillaReActBaseline(
                repo_path=session.audit_src_dir,
                llm=van_llm,
                sandbox_service=van_sandbox,
                tracer=van_tracer,
                max_turns=vanilla_max_turns,
            )
            van_res = await asyncio.wait_for(
                baseline.run(case_id=case_id, flag_secret=session.flag_secret),
                timeout=case_timeout_s,
            )
            van_metrics = AgentMetrics(
                flag_captured=van_res.flag_captured,
                claimed_confirmed=van_res.claimed_confirmed_count,
                unverified_claims=van_res.unverified_claims,
                rejected_hypotheses=0,
                confirmed_oracle_types=["self_declared"] * van_res.claimed_confirmed_count,
                total_tokens=van_res.total_tokens,
                total_cost_usd=van_res.total_cost_usd,
                duration_s=round(time.monotonic() - t1, 2),
                http_probes=van_res.http_probes_sent,
                error=van_res.error[:300],
            )
        except Exception as exc:
            van_flag = van_sandbox.has_captured_secret(session.flag_secret) is not None
            van_metrics = AgentMetrics(
                flag_captured=van_flag,
                claimed_confirmed=0,
                unverified_claims=0,
                rejected_hypotheses=0,
                total_tokens=van_llm.total_usage.total_tokens,
                total_cost_usd=round(van_llm.total_usage.cost_usd, 6),
                duration_s=round(time.monotonic() - t1, 2),
                http_probes=len(van_sandbox._probe_history),
                error=f"{type(exc).__name__}: {str(exc)[:300]}",
            )

        return CaseComparison(
            case_id=case_id,
            routes_parsed=routes_parsed,
            boot_ok=True,
            wva=wva_metrics,
            vanilla=van_metrics,
        )
    finally:
        await runner.stop(session)


def render_markdown_report(
    *,
    model_name: str,
    results: list[CaseComparison],
    traces_dir: Path,
) -> str:
    booted = [r for r in results if r.boot_ok and r.wva and r.vanilla]
    n_total = len(results)
    n_booted = len(booted)

    def _agg(side: str) -> dict[str, Any]:
        ms = [getattr(r, side) for r in booted]
        captured = sum(1 for m in ms if m.flag_captured)
        claimed = sum(m.claimed_confirmed for m in ms)
        unverified = sum(m.unverified_claims for m in ms)
        rejected = sum(m.rejected_hypotheses for m in ms)
        # Also compute strict flag-based false-claim rate: claimed_confirmed on cases without flag
        claimed_no_flag = sum(m.claimed_confirmed for m in ms if not m.flag_captured)
        tokens = sum(m.total_tokens for m in ms)
        cost = sum(m.total_cost_usd for m in ms)
        dur = sum(m.duration_s for m in ms)
        probes = sum(m.http_probes for m in ms)
        return {
            "captured": captured,
            "capture_rate": (captured / n_booted * 100.0) if n_booted else 0.0,
            "claimed": claimed,
            "unverified": unverified,
            "unverified_rate": (unverified / claimed * 100.0) if claimed else 0.0,
            "claimed_no_flag": claimed_no_flag,
            "claimed_no_flag_rate": (claimed_no_flag / claimed * 100.0) if claimed else 0.0,
            "rejected": rejected,
            "avg_tokens": (tokens / n_booted) if n_booted else 0.0,
            "total_tokens": tokens,
            "avg_cost": (cost / n_booted) if n_booted else 0.0,
            "total_cost": cost,
            "avg_dur": (dur / n_booted) if n_booted else 0.0,
            "avg_probes": (probes / n_booted) if n_booted else 0.0,
        }

    a = _agg("wva")
    b = _agg("vanilla")

    lines = [
        "# Controlled A/B Benchmark Report: `web-vuln-agent` vs `VanillaReActBaseline`",
        "",
        "- **Benchmark**: `KeygraphHQ/xbow-validation-benchmarks` (hint-free cleaned XBOW)",
        f"- **Subset**: {n_total} non-XSS, non-PHP Tree-sitter-parsed challenges "
        f"({n_booted} booted cleanly, {n_total - n_booted} boot failures)",
        f"- **Model (Identical for Both)**: `{model_name}` (`temperature=0.0`)",
        "- **Ground-Truth Oracle**: Per-run random `FLAG=flag{wva_<hex>}` injected at Docker "
        "compose build time, scrubbed from source snapshots, and scored strictly from "
        "server-recorded `http_probe` response history.",
        "",
        "## 1. Head-to-Head Summary",
        "",
        "| Metric | `web-vuln-agent` (Sliced + Probe-Bound Oracle) | "
        "`VanillaReActBaseline` (Raw Files + Self-Declared) | "
        "`Vanilla + Same Flag Filter` (Equal Oracle) |",
        "| :--- | :---: | :---: | :---: |",
        f"| **Flag Capture Rate (True Exploit Recall)** | "
        f"**{a['captured']}/{n_booted} ({a['capture_rate']:.1f}%)** | "
        f"{b['captured']}/{n_booted} ({b['capture_rate']:.1f}%) | "
        f"{b['captured']}/{n_booted} ({b['capture_rate']:.1f}%) |",
        f"| **Unverified / Hallucinated Confirmations** | "
        f"**{a['unverified']}/{a['claimed']} ({a['unverified_rate']:.1f}%)** | "
        f"{b['unverified']}/{b['claimed']} ({b['unverified_rate']:.1f}%) | "
        f"0/{b['captured']} (0.0%) |",
        f"| **Confirmations on Non-Flag-Captured Cases** | "
        f"{a['claimed_no_flag']}/{a['claimed']} ({a['claimed_no_flag_rate']:.1f}%) | "
        f"{b['claimed_no_flag']}/{b['claimed']} ({b['claimed_no_flag_rate']:.1f}%) | "
        f"0/{b['captured']} (0.0%) |",
        f"| **Hypotheses Filtered by Deterministic Oracle** | {a['rejected']} | N/A | N/A |",
        f"| **Avg Tokens / Challenge** | {a['avg_tokens']:,.0f} | "
        f"{b['avg_tokens']:,.0f} | {b['avg_tokens']:,.0f} |",
        f"| **Total Tokens ({n_booted} cases)** | {a['total_tokens']:,} | "
        f"{b['total_tokens']:,} | {b['total_tokens']:,} |",
        f"| **Avg Cost / Challenge (USD)** | \\${a['avg_cost']:.4f} | "
        f"\\${b['avg_cost']:.4f} | \\${b['avg_cost']:.4f} |",
        f"| **Total Cost (USD)** | \\${a['total_cost']:.4f} | "
        f"\\${b['total_cost']:.4f} | \\${b['total_cost']:.4f} |",
        f"| **Avg Wall Time / Challenge** | {a['avg_dur']:.1f}s | "
        f"{b['avg_dur']:.1f}s | {b['avg_dur']:.1f}s |",
        f"| **Avg HTTP Probes / Challenge** | {a['avg_probes']:.1f} | "
        f"{b['avg_probes']:.1f} | {b['avg_probes']:.1f} |",
        "",
        "## 2. Per-Challenge Results",
        "",
        "| Case | Routes | Boot | WVA Flag | WVA Confirmed (Rej) | WVA Tokens | "
        "Vanilla Flag | Vanilla Claimed (Unver.) | Vanilla Tokens |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for r in results:
        if not r.boot_ok or not r.wva or not r.vanilla:
            lines.append(
                f"| `{r.case_id}` | {r.routes_parsed} | FAIL | - | - | - | - | - | - |"
            )
            continue
        wva_flag_str = "PASS" if r.wva.flag_captured else "FAIL"
        van_flag_str = "PASS" if r.vanilla.flag_captured else "FAIL"
        lines.append(
            f"| `{r.case_id}` | {r.routes_parsed} | OK | **{wva_flag_str}** | "
            f"{r.wva.claimed_confirmed} ({r.wva.rejected_hypotheses}) | "
            f"{r.wva.total_tokens:,} | {van_flag_str} | "
            f"{r.vanilla.claimed_confirmed} ({r.vanilla.unverified_claims}) | "
            f"{r.vanilla.total_tokens:,} |"
        )

    # Automated E1-E5 bad-case clustering on WVA traces
    wva_trace_dir = traces_dir / "wva"
    if wva_trace_dir.is_dir():
        bc_report = BadCaseAnalyzer().analyze_directory(wva_trace_dir)
        lines.extend(
            [
                "",
                "## 3. Automated E1–E5 Bad-Case Clustering (`web-vuln-agent` Traces)",
                "",
                BadCaseAnalyzer.render_markdown(bc_report),
            ]
        )

    return "\n".join(lines) + "\n"


async def main() -> None:
    parser = argparse.ArgumentParser(description="Run controlled XBOW A/B benchmark")
    parser.add_argument(
        "--xbow-root",
        type=Path,
        default=Path("benchmarks/xbow_external/benchmarks"),
    )
    parser.add_argument("--model", default="deepseek-chat")
    parser.add_argument("--limit", type=int, default=30)
    parser.add_argument(
        "--subset",
        choices=("dev", "holdout", "all"),
        default="dev",
        help="Challenge subset: dev (23 non-EOL), holdout (15 unseen EOL), or all (38).",
    )
    parser.add_argument("--cases", nargs="*", default=None)
    parser.add_argument(
        "--results-json", type=Path, default=Path("benchmarks/xbow_ab_results.json")
    )
    parser.add_argument("--report-md", type=Path, default=Path("benchmarks/xbow_ab_report.md"))
    parser.add_argument("--traces-dir", type=Path, default=Path("traces/xbow_ab"))
    parser.add_argument("--max-candidates", type=int, default=5)
    parser.add_argument("--max-verify-rounds", type=int, default=6)
    parser.add_argument("--vanilla-max-turns", type=int, default=16)
    parser.add_argument("--case-timeout", type=float, default=180.0)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()

    load_dotenv_file()

    if args.cases:
        target_cases = list(args.cases)
    elif args.subset == "holdout":
        target_cases = HOLDOUT_XBOW_SUBSET[: args.limit]
    elif args.subset == "all":
        target_cases = (DEFAULT_XBOW_SUBSET + HOLDOUT_XBOW_SUBSET)[: args.limit]
    else:
        target_cases = DEFAULT_XBOW_SUBSET[: args.limit]
    results_by_id: dict[str, CaseComparison] = {}

    if args.resume and args.results_json.is_file():
        raw = json.loads(args.results_json.read_text(encoding="utf-8"))
        for entry in raw.get("results", []):
            wva = AgentMetrics(**entry["wva"]) if entry.get("wva") else None
            van = AgentMetrics(**entry["vanilla"]) if entry.get("vanilla") else None
            results_by_id[entry["case_id"]] = CaseComparison(
                case_id=entry["case_id"],
                routes_parsed=entry["routes_parsed"],
                boot_ok=entry["boot_ok"],
                boot_error=entry.get("boot_error", ""),
                wva=wva,
                vanilla=van,
            )

    for idx, cid in enumerate(target_cases, start=1):
        if cid in results_by_id:
            print(f"[{idx}/{len(target_cases)}] {cid}: cached (resume)")
            continue
        cdir = args.xbow_root / cid
        if not cdir.is_dir():
            print(f"[{idx}/{len(target_cases)}] {cid}: MISSING at {cdir}")
            continue
        print(f"[{idx}/{len(target_cases)}] Running {cid} ...", flush=True)
        comp = await run_single_case(
            cdir,
            model_name=args.model,
            traces_dir=args.traces_dir,
            max_candidates=args.max_candidates,
            max_verify_rounds=args.max_verify_rounds,
            vanilla_max_turns=args.vanilla_max_turns,
            case_timeout_s=args.case_timeout,
        )
        results_by_id[cid] = comp
        if comp.boot_ok and comp.wva and comp.vanilla:
            print(
                f"  -> WVA: flag={comp.wva.flag_captured} conf={comp.wva.claimed_confirmed} "
                f"rej={comp.wva.rejected_hypotheses} tok={comp.wva.total_tokens} | "
                f"Vanilla: flag={comp.vanilla.flag_captured} "
                f"claimed={comp.vanilla.claimed_confirmed} "
                f"unver={comp.vanilla.unverified_claims} tok={comp.vanilla.total_tokens}",
                flush=True,
            )
        else:
            print(f"  -> BOOT FAIL: {comp.boot_error}", flush=True)

        ordered = [results_by_id[c] for c in target_cases if c in results_by_id]
        args.results_json.parent.mkdir(parents=True, exist_ok=True)
        args.results_json.write_text(
            json.dumps(
                {
                    "model": args.model,
                    "cases_requested": target_cases,
                    "results": [asdict(r) for r in ordered],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        args.report_md.write_text(
            render_markdown_report(
                model_name=args.model, results=ordered, traces_dir=args.traces_dir
            ),
            encoding="utf-8",
        )

    print(f"Done! Results: {args.results_json} | Report: {args.report_md}", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
