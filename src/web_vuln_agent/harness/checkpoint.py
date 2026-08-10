"""Workspace state checkpointing (state.json) for resumable long-running audits."""

from __future__ import annotations

import os
from pathlib import Path

from web_vuln_agent.models import Stage, TaskState


class CheckpointStore:
    """Atomically persists and restores TaskState snapshots under .agent_workspace/<run_id>/."""

    def __init__(self, workspace_root: Path = Path(".agent_workspace")) -> None:
        self.workspace_root = workspace_root

    def run_dir(self, run_id: str) -> Path:
        return self.workspace_root / run_id

    def state_path(self, run_id: str) -> Path:
        return self.run_dir(run_id) / "state.json"

    def save(self, state: TaskState) -> Path:
        target_dir = self.run_dir(state.run_id)
        target_dir.mkdir(parents=True, exist_ok=True)
        path = self.state_path(state.run_id)
        tmp_path = target_dir / ".state.json.tmp"
        tmp_path.write_text(state.model_dump_json(indent=2), encoding="utf-8")
        os.replace(tmp_path, path)
        return path

    def load(self, run_id: str) -> TaskState:
        path = self.state_path(run_id)
        if not path.is_file():
            raise FileNotFoundError(f"Checkpoint not found for run_id '{run_id}' at {path}")
        return TaskState.model_validate_json(path.read_text(encoding="utf-8"))

    def exists(self, run_id: str) -> bool:
        return self.state_path(run_id).is_file()

    def list_runs(self) -> list[str]:
        if not self.workspace_root.is_dir():
            return []
        return sorted(
            d.name for d in self.workspace_root.iterdir() if (d / "state.json").is_file()
        )

    @staticmethod
    def resolve_resume_stage(state: TaskState) -> Stage:
        """Determine the earliest incomplete stage when resuming a failed or interrupted run."""
        if state.stage != Stage.FAILED:
            return state.stage
        if not state.candidates:
            return Stage.RECON
        if any(not c.audited for c in state.candidates):
            return Stage.STATIC_AUDIT
        verified_ids = {v.hypothesis.hypothesis_id for v in state.confirmed_vulns} | {
            h.hypothesis_id for h in state.rejected_hypotheses
        }
        if any(h.hypothesis_id not in verified_ids for h in state.hypotheses):
            return Stage.DYNAMIC_VERIFY
        if any(v.patch is None for v in state.confirmed_vulns):
            return Stage.PATCH_AND_REGRESS
        return Stage.COMPLETED
