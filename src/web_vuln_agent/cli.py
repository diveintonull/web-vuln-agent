"""CLI entry point for web-vuln-agent."""

from __future__ import annotations

import asyncio
import json
import secrets
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from web_vuln_agent import __version__
from web_vuln_agent.config import load_dotenv_file
from web_vuln_agent.harness.checkpoint import CheckpointStore
from web_vuln_agent.harness.orchestrator import AuditOrchestrator, OrchestratorConfig
from web_vuln_agent.llm.client import AsyncLLMClient, ModelRegistry
from web_vuln_agent.llm.tracer import ExecutionTracer, load_trace
from web_vuln_agent.mcp_servers.code_server import CodeToolService
from web_vuln_agent.mcp_servers.sandbox_server import SandboxToolService
from web_vuln_agent.models import TaskState
from web_vuln_agent.reporting.github_pr import build_pr_review_payload, post_pr_review
from web_vuln_agent.reporting.report_md import write_markdown_report
from web_vuln_agent.reporting.trace_viewer import summarize_trace, write_trace_html

app = typer.Typer(
    name="web-vuln-agent",
    help="Verification-first Web/API vulnerability auditing and patching agent.",
    no_args_is_help=True,
)
console = Console()


def _default_models_config() -> Path:
    pkg_root = Path(__file__).resolve().parents[2]
    candidate = pkg_root / "configs" / "models.yaml"
    return candidate if candidate.is_file() else Path("configs/models.yaml")


def _print_audit_summary(state: TaskState, output_label: str) -> None:
    table = Table(title=f"Audit Summary ({state.run_id})", show_header=False)
    table.add_column("Metric", style="bold cyan")
    table.add_column("Value")
    table.add_row("Repository", state.repo_path)
    table.add_row("Mode / Stage", f"{state.mode} / {state.stage.value}")
    table.add_row("Candidate Routes", str(len(state.candidates)))
    table.add_row("Confirmed Vulnerabilities", f"[bold red]{len(state.confirmed_vulns)}[/]")
    table.add_row("Rejected Hypotheses", str(len(state.rejected_hypotheses)))
    table.add_row("Total Tokens / Cost", f"{state.total_tokens:,} / ${state.total_cost_usd:.4f}")
    table.add_row("Artifact", output_label)
    console.print(table)


@app.command()
def version() -> None:
    """Print version information."""
    console.print(f"web-vuln-agent {__version__}")


@app.command()
def routes(
    repo: Annotated[
        Path, typer.Argument(exists=True, file_okay=False, help="Target repository path.")
    ],
) -> None:
    """Inspect statically extracted routes, auth decorators, and sinks."""
    code_svc = CodeToolService(repo)
    items = code_svc.list_routes()
    table = Table(title=f"Attack Surface Recon ({repo.name})")
    table.add_column("Risk", justify="right", style="bold yellow")
    table.add_column("Lang", style="blue")
    table.add_column("Method", style="cyan")
    table.add_column("Path", style="green")
    table.add_column("Auth")
    table.add_column("Suspected Vulns", style="magenta")
    table.add_column("Location")

    route_langs = {
        (r.file_path, r.start_line, r.path): r.language for r in code_svc.index.routes
    }
    for item in items:
        lang = route_langs.get(
            (str(item["file_path"]), int(item["line"]), str(item["path"])), "python"
        )
        table.add_row(
            f"{item['risk_score']:.1f}",
            lang,
            str(item["method"]),
            str(item["path"]),
            "yes" if item["has_auth"] else "no",
            ", ".join(item["suspected_vulns"]) or "-",
            f"{item['file_path']}:{item['line']}",
        )
    console.print(table)


@app.command()
def runs(
    workspace: Annotated[Path, typer.Option("--workspace", "-w")] = Path(".agent_workspace"),
) -> None:
    """List saved audit checkpoints available for resume."""
    store = CheckpointStore(workspace_root=workspace)
    run_ids = store.list_runs()
    if not run_ids:
        console.print(Panel(f"No checkpoints found in [bold]{workspace}[/]", title="Workspaces"))
        return

    table = Table(title=f"Saved Checkpoints ({workspace})")
    table.add_column("Run ID", style="cyan")
    table.add_column("Mode")
    table.add_column("Stage", style="yellow")
    table.add_column("Confirmed", justify="right")
    table.add_column("Repository")
    for rid in run_ids:
        st = store.load(rid)
        table.add_row(
            st.run_id,
            st.mode,
            st.stage.value,
            str(len(st.confirmed_vulns)),
            st.repo_path,
        )
    console.print(table)


@app.command("eval-traces")
def eval_traces(
    traces_dir: Annotated[
        Path, typer.Argument(exists=True, file_okay=False, help="Directory of JSONL traces.")
    ],
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
) -> None:
    """Analyze JSONL execution traces and cluster E1-E5 bad-case patterns."""
    from eval.badcase_analyzer import BadCaseAnalyzer

    analyzer = BadCaseAnalyzer()
    report = analyzer.analyze_directory(traces_dir)

    table = Table(title=f"Bad Case Taxonomy ({traces_dir})")
    table.add_column("Category", style="bold magenta")
    table.add_column("Count", justify="right")
    table.add_column("Share (%)", justify="right", style="yellow")
    for cat, count in report.counts.items():
        table.add_row(cat, str(count), f"{report.percentages.get(cat, 0.0):.1f}%")
    console.print(table)

    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(analyzer.render_markdown(report), encoding="utf-8")
        console.print(f"[green]Saved taxonomy report to {output}[/]")


@app.command("inspect-trace")
def inspect_trace(
    trace_file: Annotated[
        Path, typer.Argument(exists=True, dir_okay=False, help="Path to a JSONL execution trace.")
    ],
    html_output: Annotated[
        Path | None,
        typer.Option("--html", help="Export a standalone HTML execution timeline."),
    ] = None,
) -> None:
    """Inspect a JSONL execution trace timeline and optionally export HTML."""
    events = load_trace(trace_file)
    summary = summarize_trace(events)

    table = Table(title=f"Trace Timeline ({summary['run_id'] or trace_file.name})")
    table.add_column("#", justify="right")
    table.add_column("Actor", style="cyan")
    table.add_column("Event", style="green")
    table.add_column("Tool")
    table.add_column("Status", style="yellow")
    table.add_column("Latency", justify="right")
    for ev in events:
        table.add_row(
            str(ev.seq),
            ev.actor,
            ev.event_type,
            ev.tool_name or "-",
            ev.status,
            f"{ev.latency_ms:.1f}ms",
        )
    console.print(table)
    console.print(
        f"Events: [bold]{summary['total_events']}[/] | "
        f"Confirmed: [bold green]{summary['oracle_confirmed']}[/] | "
        f"Rejected: [bold yellow]{summary['oracle_rejected']}[/] | "
        f"Tokens: [bold]{summary['total_tokens']:,}[/]"
    )

    if html_output is not None:
        written = write_trace_html(events, html_output)
        console.print(f"[green]Exported HTML timeline to {written}[/]")


@app.command()
def scan(
    repo: Annotated[
        Path, typer.Argument(exists=True, file_okay=False, help="Target repository path.")
    ],
    output: Annotated[Path, typer.Option("--output", "-o")] = Path("reports/audit_report.md"),
    model: Annotated[str, typer.Option("--model", "-m")] = "deepseek-chat",
    models_config: Annotated[Path | None, typer.Option("--models-config")] = None,
    base_url: Annotated[
        str | None,
        typer.Option("--base-url", help="Use an already running target URL instead of Docker."),
    ] = None,
    trace_dir: Annotated[Path, typer.Option("--trace-dir")] = Path("traces"),
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Run static recon and audit without sandbox.")
    ] = False,
    no_patch: Annotated[
        bool, typer.Option("--no-patch", help="Skip automated patch generation stage.")
    ] = False,
) -> None:
    """Run full-repository vulnerability audit, sandbox verification, and patching."""
    load_dotenv_file()
    cfg_path = models_config or _default_models_config()
    registry = ModelRegistry.from_yaml(cfg_path)
    try:
        spec = registry.get(model)
    except KeyError as exc:
        console.print(f"[bold red]Model configuration error:[/] {exc}")
        raise typer.Exit(code=1) from exc

    llm_client = AsyncLLMClient(spec)
    run_id = f"run-{secrets.token_hex(4)}"
    tracer = ExecutionTracer(run_id=run_id, trace_path=trace_dir / f"{run_id}.jsonl")
    checkpoint_store = CheckpointStore()
    sandbox_svc = None if dry_run else SandboxToolService(base_url_override=base_url)
    async def _reload_sandbox() -> None:
        if sandbox_svc is not None and sandbox_svc.session is not None:
            await sandbox_svc.restart_app()

    orchestrator = AuditOrchestrator(
        repo_path=repo,
        llm=llm_client,
        sandbox_service=sandbox_svc,
        tracer=tracer,
        checkpoint_store=checkpoint_store,
        config=OrchestratorConfig(
            dry_run=dry_run,
            run_patch=not no_patch,
            on_patch_applied=_reload_sandbox if (sandbox_svc and not base_url) else None,
        ),
    )

    async def _execute() -> None:
        if sandbox_svc is not None and not base_url:
            await sandbox_svc.start_app(str(repo))
        try:
            state = await orchestrator.run()
            report_path = write_markdown_report(state, output)
            _print_audit_summary(state, str(report_path))
        finally:
            if sandbox_svc is not None:
                await sandbox_svc.stop_app()

    asyncio.run(_execute())


@app.command("pr-audit")
def pr_audit(
    repo: Annotated[
        Path, typer.Argument(exists=True, file_okay=False, help="Target git repository.")
    ],
    base: Annotated[str, typer.Option("--base", help="Base git ref.")] = "main",
    head: Annotated[str, typer.Option("--head", help="Head git ref.")] = "HEAD",
    model: Annotated[str, typer.Option("--model", "-m")] = "deepseek-chat",
    models_config: Annotated[Path | None, typer.Option("--models-config")] = None,
    output: Annotated[Path, typer.Option("--output", "-o")] = Path("reports/pr_review.json"),
    dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
    github_repo: Annotated[str | None, typer.Option("--github-repo")] = None,
    pr_number: Annotated[int | None, typer.Option("--pr-number")] = None,
) -> None:
    """Run incremental audit scoped to routes impacted by a git diff."""
    load_dotenv_file()
    cfg_path = models_config or _default_models_config()
    spec = ModelRegistry.from_yaml(cfg_path).get(model)
    llm_client = AsyncLLMClient(spec)
    run_id = f"pr-{secrets.token_hex(4)}"
    tracer = ExecutionTracer(run_id=run_id, trace_path=Path("traces") / f"{run_id}.jsonl")
    sandbox_svc = None if dry_run else SandboxToolService()
    orchestrator = AuditOrchestrator(
        repo_path=repo,
        llm=llm_client,
        sandbox_service=sandbox_svc,
        tracer=tracer,
        checkpoint_store=CheckpointStore(),
        config=OrchestratorConfig(
            dry_run=dry_run,
            mode="pr",
            base_ref=base,
            head_ref=head,
        ),
    )

    async def _execute() -> None:
        if sandbox_svc is not None:
            await sandbox_svc.start_app(str(repo))
        try:
            state = await orchestrator.run()
            payload = build_pr_review_payload(state)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            _print_audit_summary(state, str(output))
            if github_repo and pr_number is not None:
                await post_pr_review(github_repo, pr_number, payload)
                console.print(f"[cyan]Posted review to {github_repo}#{pr_number}[/]")
        finally:
            if sandbox_svc is not None:
                await sandbox_svc.stop_app()

    asyncio.run(_execute())


@app.command()
def resume(
    run_id: Annotated[str, typer.Argument(help="Previous run ID under .agent_workspace/.")],
    workspace: Annotated[Path, typer.Option("--workspace", "-w")] = Path(".agent_workspace"),
    output: Annotated[Path, typer.Option("--output", "-o")] = Path("reports/audit_report.md"),
    model: Annotated[str, typer.Option("--model", "-m")] = "deepseek-chat",
    models_config: Annotated[Path | None, typer.Option("--models-config")] = None,
    base_url: Annotated[str | None, typer.Option("--base-url")] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
) -> None:
    """Resume an interrupted audit run from its latest checkpoint."""
    load_dotenv_file()
    store = CheckpointStore(workspace_root=workspace)
    if not store.exists(run_id):
        console.print(f"[bold red]Checkpoint not found[/] for run_id={run_id} in {workspace}")
        raise typer.Exit(code=1)

    state = store.load(run_id)
    cfg_path = models_config or _default_models_config()
    spec = ModelRegistry.from_yaml(cfg_path).get(model)
    llm_client = AsyncLLMClient(spec)
    tracer = ExecutionTracer(run_id=run_id, trace_path=workspace / run_id / "trace.jsonl")
    sandbox_svc = None if dry_run else SandboxToolService(base_url_override=base_url)
    orchestrator = AuditOrchestrator(
        repo_path=Path(state.repo_path),
        llm=llm_client,
        sandbox_service=sandbox_svc,
        tracer=tracer,
        checkpoint_store=store,
        config=OrchestratorConfig(dry_run=dry_run),
    )

    async def _execute() -> None:
        if sandbox_svc is not None and not base_url:
            await sandbox_svc.start_app(state.repo_path)
        try:
            updated = await orchestrator.run(state=state)
            report_path = write_markdown_report(updated, output)
            _print_audit_summary(updated, str(report_path))
        finally:
            if sandbox_svc is not None:
                await sandbox_svc.stop_app()

    asyncio.run(_execute())


if __name__ == "__main__":
    app()
