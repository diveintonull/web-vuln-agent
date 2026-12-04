"""Main Planner / Orchestrator state machine coordinating all audit stages."""

from __future__ import annotations

import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from web_vuln_agent.analysis.diff_impact import DiffImpactAnalyzer
from web_vuln_agent.harness.checkpoint import CheckpointStore
from web_vuln_agent.harness.context_manager import ContextManager
from web_vuln_agent.harness.skills import SkillLoader
from web_vuln_agent.harness.subagents import (
    ExploitVerifierAgent,
    PatchAgent,
    StaticAuditAgent,
)
from web_vuln_agent.llm.client import LLMClientProtocol
from web_vuln_agent.llm.tracer import ExecutionTracer
from web_vuln_agent.mcp_servers.client import MCPStdioClient, MCPToolRouter
from web_vuln_agent.mcp_servers.code_server import CodeToolService
from web_vuln_agent.mcp_servers.guard_proxy import MCPGuardClient
from web_vuln_agent.mcp_servers.patch_server import PatchToolService
from web_vuln_agent.mcp_servers.sandbox_server import SandboxToolService
from web_vuln_agent.models import Stage, TaskState


@dataclass
class OrchestratorConfig:
    dry_run: bool = False
    mode: str = "full"
    base_ref: str | None = None
    head_ref: str | None = None
    diff_text: str | None = None
    max_candidates: int = 20
    max_verify_rounds: int = 4
    run_patch: bool = True
    oracle_context: dict[str, Any] = field(default_factory=dict)
    identities: dict[str, dict[str, str]] = field(default_factory=dict)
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
        checkpoint_store: CheckpointStore | None = None,
        context_manager: ContextManager | None = None,
        guard_client: MCPGuardClient | None = None,
        stdio_clients: dict[str, MCPStdioClient] | None = None,
        config: OrchestratorConfig | None = None,
    ) -> None:
        self.repo_path = repo_path.resolve()
        self.llm = llm
        self.config = config or OrchestratorConfig()
        self.code_service = code_service or CodeToolService(self.repo_path)
        self.sandbox_service = sandbox_service
        if self.sandbox_service is not None and self.config.identities:
            self.sandbox_service.set_identities(self.config.identities)
        self.patch_service = patch_service or PatchToolService(
            self.repo_path, sandbox_service=self.sandbox_service
        )
        self.skill_loader = skill_loader or SkillLoader()
        self.tracer = tracer
        self.checkpoint_store = checkpoint_store
        self.context_manager = context_manager or ContextManager()
        self.guard_client = guard_client or MCPGuardClient(tracer=self.tracer)
        self.tool_router = MCPToolRouter(
            code_service=self.code_service,
            sandbox_service=self.sandbox_service,
            patch_service=self.patch_service,
            guard_client=self.guard_client,
            stdio_clients=stdio_clients,
        )

        self.static_agent = StaticAuditAgent(
            llm=self.llm,
            code_service=self.code_service,
            skill_loader=self.skill_loader,
            tracer=self.tracer,
            tool_router=self.tool_router,
            context_manager=self.context_manager,
        )
        self.verifier_agent = (
            ExploitVerifierAgent(
                llm=self.llm,
                sandbox_service=self.sandbox_service,
                tracer=self.tracer,
                tool_router=self.tool_router,
                context_manager=self.context_manager,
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
            tool_router=self.tool_router,
            context_manager=self.context_manager,
        )

    def _save_checkpoint(self, state: TaskState) -> None:
        state.total_tokens = self.llm.total_usage.total_tokens
        state.total_cost_usd = self.llm.total_usage.cost_usd
        state.touch()
        if self.checkpoint_store is not None:
            if self.context_manager.notes_path is None:
                self.context_manager.notes_path = (
                    self.checkpoint_store.run_dir(state.run_id) / "notes.md"
                )
            self.context_manager.sync_notes(state)
            self.checkpoint_store.save(state)

    def _transition(self, state: TaskState, next_stage: Stage) -> None:
        prev = state.stage
        state.stage = next_stage
        self._save_checkpoint(state)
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
            state = TaskState(
                run_id=run_id,
                repo_path=str(self.repo_path),
                mode=self.config.mode,
                base_ref=self.config.base_ref,
                head_ref=self.config.head_ref,
            )
        elif state.stage == Stage.FAILED:
            state.stage = CheckpointStore.resolve_resume_stage(state)
        self._save_checkpoint(state)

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
        if self.config.mode == "pr":
            analyzer = DiffImpactAnalyzer(self.code_service.index, self.code_service.slicer)
            diff_text = self.config.diff_text
            if diff_text is None:
                diff_text = analyzer.get_git_diff(
                    self.repo_path,
                    base_ref=self.config.base_ref or "main",
                    head_ref=self.config.head_ref or "HEAD",
                )
            targets = analyzer.find_impacted_targets(diff_text)
        else:
            targets = self.code_service.slicer.build_candidate_targets()
        # Deduplicate multi-method routes sharing the exact same handler (keep highest-risk)
        deduped = []
        seen_handlers: set[tuple[str, str]] = set()
        for t in targets:
            key = (t.route.file_path, t.route.handler_name)
            if key in seen_handlers:
                continue
            seen_handlers.add(key)
            deduped.append(t)
        state.candidates = deduped[: self.config.max_candidates]
        if self.tracer:
            self.tracer.record(
                actor="orchestrator",
                event_type="recon_summary",
                result_summary={
                    "mode": self.config.mode,
                    "total_routes": len(targets),
                    "selected_candidates": len(state.candidates),
                },
            )

    async def _run_static_audit(self, state: TaskState) -> None:
        for candidate in state.candidates:
            if candidate.audited:
                continue
            notes = self.context_manager.render_notes(state)
            hyps = await self.static_agent.audit_target(candidate, notes_text=notes)
            state.hypotheses.extend(hyps)
            candidate.audited = True
            self._save_checkpoint(state)

    async def _run_dynamic_verify(self, state: TaskState) -> None:
        if self.verifier_agent is None:
            return
        already_verified = {v.hypothesis.hypothesis_id for v in state.confirmed_vulns} | {
            h.hypothesis_id for h in state.rejected_hypotheses
        }
        for hyp in state.hypotheses:
            if hyp.hypothesis_id in already_verified:
                continue
            notes = self.context_manager.render_notes(state)
            confirmed = await self.verifier_agent.verify_hypothesis(
                hyp, oracle_context=self.config.oracle_context, notes_text=notes
            )
            if confirmed is not None:
                state.confirmed_vulns.append(confirmed)
                self._save_checkpoint(state)
                if (
                    self.config.oracle_context.get("flag_capture_required")
                    and confirmed.oracle.oracle_type == "flag_capture"
                ):
                    break
            else:
                state.rejected_hypotheses.append(hyp)
                self._save_checkpoint(state)

    async def _run_patch_and_regress(self, state: TaskState) -> None:
        for vuln in state.confirmed_vulns:
            if vuln.patch is not None:
                continue
            patch_res = await self.patch_agent.generate_and_verify_patch(
                vuln,
                oracle_context=self.config.oracle_context,
                smoke_requests=self.config.smoke_requests,
                test_command=self.config.test_command,
                on_patch_applied=self.config.on_patch_applied,
            )
            vuln.patch = patch_res
            self._save_checkpoint(state)
