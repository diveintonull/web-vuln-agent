"""Basic tests for domain models and CLI scaffold."""

from typer.testing import CliRunner

from web_vuln_agent.cli import app
from web_vuln_agent.models import (
    Confidence,
    OracleResult,
    RouteInfo,
    Stage,
    TaskState,
    VulnHypothesis,
    VulnType,
)

runner = CliRunner()


def test_task_state_roundtrip() -> None:
    state = TaskState(run_id="run-001", repo_path="/tmp/demo")
    assert state.stage == Stage.RECON
    payload = state.model_dump_json()
    restored = TaskState.model_validate_json(payload)
    assert restored.run_id == "run-001"
    assert restored.stage == Stage.RECON


def test_hypothesis_and_oracle_models() -> None:
    route = RouteInfo(
        method="GET",
        path="/api/orders/<int:order_id>",
        handler_name="get_order",
        file_path="app.py",
        start_line=10,
        end_line=20,
    )
    hyp = VulnHypothesis(
        hypothesis_id="h1",
        target_id="t1",
        vuln_type=VulnType.IDOR,
        title="Unchecked order ownership",
        summary="Missing user_id check on order fetch.",
        file_path=route.file_path,
        line=15,
        trigger_path="GET /api/orders/2",
    )
    oracle = OracleResult(confirmed=True, oracle_type="idor", matched_canary="CANARY_USER_B")
    assert hyp.status == Confidence.SUSPECTED
    assert oracle.confirmed is True


def test_cli_version() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "web-vuln-agent" in result.stdout
