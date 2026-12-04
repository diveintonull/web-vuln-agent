"""Tests for dotenv loading, crash-recovery checkpoints, and context compaction."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from web_vuln_agent.config import load_dotenv_file
from web_vuln_agent.harness import (
    AuditOrchestrator,
    CheckpointStore,
    ContextManager,
    OrchestratorConfig,
)
from web_vuln_agent.llm import LLMResponse, LLMUsage
from web_vuln_agent.models import Stage


class FlakyLLM:
    """Mock LLM that fails on a designated call number to simulate mid-run crashes."""

    def __init__(self, fail_on_call: int | None = None) -> None:
        self.model_name = "mock-flaky"
        self.total_usage = LLMUsage()
        self.fail_on_call = fail_on_call
        self.call_count = 0

    async def complete(
        self,
        messages: list[dict[str, Any]],
        *,
        temperature: float = 0.0,
        max_tokens: int = 2048,
        response_format: dict[str, Any] | None = None,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str | dict[str, Any] | None = None,
    ) -> LLMResponse:
        self.call_count += 1
        if self.fail_on_call == self.call_count:
            raise RuntimeError("simulated network outage during static audit")
        usage = LLMUsage(prompt_tokens=200, completion_tokens=50, total_tokens=250, cost_usd=0.0001)
        self.total_usage.add(usage)
        return LLMResponse(content='{"hypotheses": []}', model=self.model_name, usage=usage)


def test_dotenv_loader_respects_existing_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        '# comment\nDEEPSEEK_API_KEY="from-file"\nEXISTING_KEY=from-file\nEMPTY_KEY=\n',
        encoding="utf-8",
    )
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.setenv("EXISTING_KEY", "from-shell")

    loaded = load_dotenv_file(env_file)
    assert loaded == {"DEEPSEEK_API_KEY": "from-file"}
    assert "EXISTING_KEY" not in loaded


async def test_checkpoint_resume_skips_already_audited_candidates(
    vuln_flask_app_path: Path,
    tmp_path: Path,
) -> None:
    store = CheckpointStore(workspace_root=tmp_path / ".agent_workspace")

    # First run crashes on candidate #2 out of 3
    flaky_llm = FlakyLLM(fail_on_call=2)
    orch1 = AuditOrchestrator(
        repo_path=vuln_flask_app_path,
        llm=flaky_llm,
        checkpoint_store=store,
        config=OrchestratorConfig(dry_run=True, max_candidates=3),
    )

    with pytest.raises(RuntimeError, match="simulated network outage"):
        await orch1.run()

    runs = store.list_runs()
    assert len(runs) == 1
    run_id = runs[0]
    saved_state = store.load(run_id)
    assert saved_state.stage == Stage.FAILED
    assert sum(1 for c in saved_state.candidates if c.audited) == 1
    assert saved_state.notes_path is not None
    assert Path(saved_state.notes_path).is_file()

    # Resume with healthy LLM: must only audit the remaining 2 candidates!
    healthy_llm = FlakyLLM(fail_on_call=None)
    orch2 = AuditOrchestrator(
        repo_path=vuln_flask_app_path,
        llm=healthy_llm,
        checkpoint_store=store,
        config=OrchestratorConfig(dry_run=True, max_candidates=3),
    )
    resumed = await orch2.run(state=saved_state)
    assert resumed.stage == Stage.COMPLETED
    assert all(c.audited for c in resumed.candidates)
    assert healthy_llm.call_count == 2


def test_context_manager_compaction_on_turns_and_tokens() -> None:
    cm = ContextManager(max_tokens=1000, max_turns=6, keep_recent_turns=3)
    messages: list[dict[str, Any]] = [{"role": "system", "content": "You are a security agent."}]
    for i in range(1, 9):
        messages.append({"role": "user", "content": f"Tool observation turn {i}"})

    assert cm.should_compact(messages) is True
    compacted = cm.compact_messages(messages, notes_text="# Workspace Notes\n- Audited /api/orders")

    # 1 system + 1 summary + 3 recent turns = 5 messages
    assert len(compacted) == 5
    assert compacted[0]["role"] == "system"
    assert "Workspace Notes" in compacted[1]["content"]
    assert "5 earlier messages summarized" in compacted[1]["content"]
    assert compacted[-1]["content"] == "Tool observation turn 8"
    assert compacted[-3]["content"] == "Tool observation turn 6"

    # Also triggers on token budget even with few turns
    huge_msgs = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "x" * 6000},
        {"role": "assistant", "content": "ok"},
    ]
    assert cm.should_compact(huge_msgs) is True


def test_context_manager_preserves_atomic_tool_call_groups() -> None:
    """Compaction must never orphan role='tool' messages from preceding assistant tool_calls."""
    cm = ContextManager(max_tokens=16_000, max_turns=4, keep_recent_turns=1)
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "initial prompt"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "id": "tc1",
                    "type": "function",
                    "function": {"name": "http_probe", "arguments": "{}"},
                },
            ],
        },
        {"role": "tool", "tool_call_id": "tc1", "name": "http_probe", "content": "resp1"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "id": "tc2",
                    "type": "function",
                    "function": {"name": "http_probe", "arguments": "{}"},
                },
                {
                    "id": "tc3",
                    "type": "function",
                    "function": {"name": "check_oracle", "arguments": "{}"},
                },
            ],
        },
        {"role": "tool", "tool_call_id": "tc2", "name": "http_probe", "content": "resp2"},
        {"role": "tool", "tool_call_id": "tc3", "name": "check_oracle", "content": "resp3"},
    ]

    compacted = cm.compact_messages(messages, notes_text="notes")
    # Must keep system + summary + the entire final atomic group [assistant(tc2,tc3), tool2, tool3]
    assert [m["role"] for m in compacted] == ["system", "user", "assistant", "tool", "tool"]
    assert compacted[2]["tool_calls"][0]["id"] == "tc2"
    assert compacted[3]["tool_call_id"] == "tc2"
    assert compacted[4]["tool_call_id"] == "tc3"
