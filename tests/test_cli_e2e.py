"""End-to-end CLI and CI workflow regression tests."""

from __future__ import annotations

from pathlib import Path

import yaml  # type: ignore[import-untyped]
from typer.testing import CliRunner

from web_vuln_agent.cli import app
from web_vuln_agent.harness import CheckpointStore
from web_vuln_agent.llm import ExecutionTracer
from web_vuln_agent.models import Stage, TaskState

runner = CliRunner()


def test_cli_routes_command(vuln_flask_app_path: Path) -> None:
    result = runner.invoke(app, ["routes", str(vuln_flask_app_path)])
    assert result.exit_code == 0
    assert "/api/orders" in result.stdout
    assert "idor" in result.stdout
    assert "ssrf" in result.stdout


def test_cli_runs_and_resume_missing(tmp_path: Path) -> None:
    ws = tmp_path / ".agent_workspace"
    empty_res = runner.invoke(app, ["runs", "--workspace", str(ws)])
    assert empty_res.exit_code == 0
    assert "No checkpoints found" in empty_res.stdout

    store = CheckpointStore(workspace_root=ws)
    store.save(TaskState(run_id="run-demo1", repo_path="/tmp/demo", stage=Stage.STATIC_AUDIT))
    list_res = runner.invoke(app, ["runs", "--workspace", str(ws)])
    assert list_res.exit_code == 0
    assert "run-demo1" in list_res.stdout

    missing_res = runner.invoke(app, ["resume", "nonexistent-id", "--workspace", str(ws)])
    assert missing_res.exit_code == 1
    assert "Checkpoint not found" in missing_res.stdout


def test_cli_eval_traces_and_unknown_model(vuln_flask_app_path: Path, tmp_path: Path) -> None:
    traces_dir = tmp_path / "traces"
    tracer = ExecutionTracer("run-cli-eval", traces_dir / "sample.jsonl")
    tracer.record(
        actor="exploit_verifier",
        event_type="oracle_verdict",
        status="rejected",
    )
    out_md = tmp_path / "taxonomy.md"

    res = runner.invoke(app, ["eval-traces", str(traces_dir), "--output", str(out_md)])
    assert res.exit_code == 0
    assert "E4_FALSE_POSITIVE" in res.stdout
    assert out_md.is_file()
    assert "E4_FALSE_POSITIVE" in out_md.read_text(encoding="utf-8")

    bad_model = runner.invoke(
        app, ["scan", str(vuln_flask_app_path), "--model", "nonexistent-model", "--dry-run"]
    )
    assert bad_model.exit_code == 1
    assert "Model configuration error" in bad_model.stdout


def test_github_action_yaml_is_valid() -> None:
    action_path = Path("github-action/action.yml")
    assert action_path.is_file()
    data = yaml.safe_load(action_path.read_text(encoding="utf-8"))
    assert data["runs"]["using"] == "composite"
    assert {"base-ref", "head-ref", "model", "dry-run", "post-review"} <= set(data["inputs"])
    assert len(data["runs"]["steps"]) >= 3


def test_cli_inspect_trace_exports_html(tmp_path: Path) -> None:
    trace_file = tmp_path / "demo.jsonl"
    tracer = ExecutionTracer("run-vis-1", trace_file)
    tracer.record(
        actor="static_audit",
        event_type="tool_call",
        tool_name="code_server.get_slice",
        arguments={"route_path": "/api/orders/<int:order_id>"},
        latency_ms=8.4,
    )
    tracer.record(
        actor="exploit_verifier",
        event_type="oracle_verdict",
        tool_name="sandbox_server.check_oracle",
        status="confirmed",
        result_summary={"confirmed": True},
    )
    html_out = tmp_path / "timeline.html"

    res = runner.invoke(app, ["inspect-trace", str(trace_file), "--html", str(html_out)])
    assert res.exit_code == 0
    assert "run-vis-1" in res.stdout
    assert html_out.is_file()
    html_text = html_out.read_text(encoding="utf-8")
    assert "code_server.get_slice" in html_text
    assert "Oracle Confirmed" in html_text
