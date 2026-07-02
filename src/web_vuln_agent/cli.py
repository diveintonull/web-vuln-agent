"""CLI entry point for web-vuln-agent."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from web_vuln_agent import __version__

app = typer.Typer(
    name="web-vuln-agent",
    help="Verification-first Web/API vulnerability auditing and patching agent.",
    no_args_is_help=True,
)
console = Console()


@app.command()
def version() -> None:
    """Print version information."""
    console.print(f"web-vuln-agent {__version__}")


@app.command()
def scan(
    repo: Annotated[
        Path, typer.Argument(exists=True, file_okay=False, help="Target repository path.")
    ],
    output: Annotated[Path, typer.Option("--output", "-o")] = Path("reports/audit_report.md"),
    model: Annotated[str, typer.Option("--model", "-m")] = "deepseek-chat",
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Run static recon only without sandbox.")
    ] = False,
) -> None:
    """Run full-repository vulnerability audit and verification."""
    console.print(
        f"[bold cyan]web-vuln-agent[/] scanning [green]{repo}[/] "
        f"(model={model}, dry_run={dry_run}, output={output})"
    )
    raise typer.Exit(code=0)


@app.command("pr-audit")
def pr_audit(
    repo: Annotated[
        Path, typer.Argument(exists=True, file_okay=False, help="Target git repository.")
    ],
    base: Annotated[str, typer.Option("--base", help="Base git ref.")] = "main",
    head: Annotated[str, typer.Option("--head", help="Head git ref.")] = "HEAD",
) -> None:
    """Run incremental audit scoped to routes impacted by a git diff."""
    console.print(f"[bold cyan]pr-audit[/] repo={repo} range={base}..{head}")
    raise typer.Exit(code=0)


@app.command()
def resume(
    run_id: Annotated[str, typer.Argument(help="Previous run ID under .agent_workspace/.")],
    workspace: Annotated[Path, typer.Option("--workspace", "-w")] = Path(".agent_workspace"),
) -> None:
    """Resume an interrupted audit run from its latest checkpoint."""
    console.print(f"[bold cyan]resume[/] run_id={run_id} workspace={workspace}")
    raise typer.Exit(code=0)


if __name__ == "__main__":
    app()
