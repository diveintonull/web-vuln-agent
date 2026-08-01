"""Main Planner / Orchestrator state machine coordinating all audit stages."""

from __future__ import annotations

import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from web_vuln_agent.harness.skills import SkillLoader
from web_vuln_agent.harness.subagents import (
    ExploitVerifierAgent,
    PatchAgent,
    StaticAuditAgent,
)
from web_vuln_agent.llm.client import LLMClientProtocol
from web_vuln_agent.llm.tracer import ExecutionTracer
from web_vuln_agent.mcp_servers.code_server import CodeToolService
from web_vuln_agent.mcp_servers.patch_server import PatchToolService
from web_vuln_agent.mcp_servers.sandbox_server import SandboxToolService
from web_vuln_agent.models import Stage, TaskState


@dataclass
class OrchestratorConfig:
    dry_run: bool = False
    max_candidates: int = 20
    max_verify_rounds: int = 4
    run_patch: bool = True
    oracle_context: dict[str, Any] = field(default_factory=dict)
    smoke_requests: list[dict[str, Any]] = field(default_factory=list)
    test_command: str = ""
    on_patch_applied: Callable[[], Awaitable[None]] | None = None


class AuditOrchestrator:
    """State-machine planner: RECON -> STATIC_AUDIT -> DYNAMIC_VERIFY -> PATCH_AND_REGRESS."""

    def __init__(
        self,
        repo_path: Path,
        llm: LLMClientProtocol,
        *,
        code_service: CodeToolService | None = None,
        sandbox_service: SandboxToolService | None = None,
        patch_service: PatchToolService | None = None,
        skill_loader: SkillLoader | None = None,
        tracer: ExecutionTracer | None = None,
        config: OrchestratorConfig | None = None,
    ) -> None:
        self.repo_path = repo_path.resolve()
        self.llm = llm
        self.config = config or OrchestratorConfig()
        self.code_service = code_service or CodeToolService(self.repo_path)
        self.sandbox_service = sandbox_service
        self.patch_service = patch_service or PatchToolService(
            self.repo_path, sandbox_service=self.sandbox_service
        )
        self.skill_loader = skill_loader or SkillLoader()
        self.tracer = tracer

        self.static_agent = StaticAuditAgent(
            llm=self.llm,
            code_service=self.code_service,
            skill_loader=self.skill_loader,
            tracer=self.tracer,
        )
        self.verifier_agent = (
            ExploitVerifierAgent(
                llm=self.llm,
                sandbox_service=self.sandbox_service,
                tracer=self.tracer,
                max_rounds=self.config.max_verify_rounds,
            )
            if self.sandbox_service is not None
            else None
        )
        self.patch_agent = PatchAgent(
            llm=self.llm,
            code_service=self.code_service,
            patch_service=self.patch_service,
            tracer=self.tracer,
        )

    def _transition(self, state: TaskState, next_stage: Stage) -> None:
        prev = state.stage
        state.stage = next_stage
        state.total_tokens = self.llm.total_usage.total_tokens
        state.total_cost_usd = self.llm.total_usage.cost_usd
        state.touch()
        if self.tracer:
            self.tracer.record(
                actor="orchestrator",
                event_type="stage_transition",
                arguments={"from": prev.value, "to": next_stage.value},
                tokens=state.total_tokens,
                cost_usd=state.total_cost_usd,
            )

    async def run(self, state: TaskState | None = None) -> TaskState:
        """Execute full or resumed audit pipeline."""
        if state is None:
            run_id = self.tracer.run_id if self.tracer else f"run-{secrets.token_hex(4)}"
            state = TaskState(run_id=run_id, repo_path=str(self.repo_path))

        try:
            if state.stage == Stage.RECON:
                await self._run_recon(state)
                self._transition(state, Stage.STATIC_AUDIT)

            if state.stage == Stage.STATIC_AUDIT:
                await self._run_static_audit(state)
                if self.config.dry_run or self.verifier_agent is None:
                    self._transition(state, Stage.COMPLETED)
                    return state
                self._transition(state, Stage.DYNAMIC_VERIFY)

            if state.stage == Stage.DYNAMIC_VERIFY:
                await self._run_dynamic_verify(state)
                if not self.config.run_patch or not state.confirmed_vulns:
                    self._transition(state, Stage.COMPLETED)
                    return state
                self._transition(state, Stage.PATCH_AND_REGRESS)

            if state.stage == Stage.PATCH_AND_REGRESS:
                await self._run_patch_and_regress(state)
                self._transition(state, Stage.COMPLETED)

            return state
        except Exception as exc:
            if self.tracer:
                self.tracer.record(
                    actor="orchestrator",
                    event_type="error",
                    status="failed",
                    error=str(exc),
                )
            self._transition(state, Stage.FAILED)
            raise

    async def _run_recon(self, state: TaskState) -> None:
        targets = self.code_service.slicer.build_candidate_targets()
        state.candidates = targets[: self.config.max_candidates]
        if self.tracer:
            self.tracer.record(
                actor="orchestrator",
                event_type="recon_summary",
                result_summary={
                    "total_routes": len(targets),
                    "selected_candidates": len(state.candidates),
                },
            )

    async def _run_static_audit(self, state: TaskState) -> None:
        for candidate in state.candidates:
            if candidate.audited:
                continue
            hyps = await self.static_agent.audit_target(candidate)
            state.hypotheses.extend(hyps)
            candidate.audited = True

    async def _run_dynamic_verify(self, state: TaskState) -> None:
        if self.verifier_agent is None:
            return
        already_verified = {v.hypothesis.hypothesis_id for v in state.confirmed_vulns} | {
            h.hypothesis_id for h in state.rejected_hypotheses
        }
        for hyp in state.hypotheses:
            if hyp.hypothesis_id in already_verified:
                continue
            confirmed = await self.verifier_agent.verify_hypothesis(
                hyp, oracle_context=self.config.oracle_context
            )
            if confirmed is not None:
                state.confirmed_vulns.append(confirmed)
            else:
                state.rejected_hypotheses.append(hyp)

    async def _run_patch_and_regress(self, state: TaskState) -> None:
        for vuln in state.confirmed_vulns:
            if vuln.patch is not None:
                continue
            patch_res = await self.patch_agent.generate_and_verify_patch(
                vuln,
                oracle_context=self.config.oracle_context,
                smoke_requests=self.config.smoke_requests,
                test_command=self.config.test_command,
            )
            if patch_res.applied and self.config.on_patch_applied is not None:
                await self.config.on_patch_applied()
                # Re-run PoC & smoke tests against the reloaded service
                poc_out = await self.patch_service.rerun_poc(
                    poc_requests=vuln.poc_steps,
                    vuln_type=vuln.hypothesis.vuln_type.value,
                    oracle_kwargs=self.config.oracle_context,
                )
                test_out = await self.patch_service.run_tests(
                    command=self.config.test_command,
                    smoke_requests=self.config.smoke_requests,
                )
                patch_res.poc_blocked = bool(poc_out.get("poc_blocked", False))
                patch_res.tests_passed = bool(test_out.get("passed", False))
            vuln.patch = patch_res
