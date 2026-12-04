"""Generic Docker manifest evaluation runner for local multi-language benchmark suites."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from web_vuln_agent.harness import AuditOrchestrator, OrchestratorConfig
from web_vuln_agent.llm import ExecutionTracer, LLMClientProtocol
from web_vuln_agent.mcp_servers import SandboxToolService
from web_vuln_agent.models import VulnType


@dataclass
class BenchmarkCase:
    case_id: str
    repo_path: Path
    expected_vuln_type: VulnType
    dockerfile: str = "Dockerfile"
    oracle_context: dict[str, Any] = field(default_factory=dict)
    identities: dict[str, dict[str, str]] = field(default_factory=dict)
    smoke_requests: list[dict[str, Any]] = field(default_factory=list)
    test_command: str = ""
    base_url: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class CaseRunResult:
    case_id: str
    expected_vuln_type: str
    detected: bool
    confirmed_count: int
    false_positive_count: int
    rejected_count: int
    patched_and_verified: bool
    total_tokens: int
    total_cost_usd: float
    trace_path: str
    error: str = ""


@dataclass
class BenchmarkSummary:
    benchmark_name: str
    version_tag: str
    model_name: str
    total_cases: int
    detected_cases: int
    detection_rate: float
    false_positive_rate: float
    patch_success_rate: float
    avg_tokens_per_case: float
    avg_cost_usd_per_case: float
    results: list[CaseRunResult] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)


def summarize_results(
    benchmark_name: str,
    version_tag: str,
    model_name: str,
    results: list[CaseRunResult],
) -> BenchmarkSummary:
    total = len(results)
    if total == 0:
        return BenchmarkSummary(
            benchmark_name=benchmark_name,
            version_tag=version_tag,
            model_name=model_name,
            total_cases=0,
            detected_cases=0,
            detection_rate=0.0,
            false_positive_rate=0.0,
            patch_success_rate=0.0,
            avg_tokens_per_case=0.0,
            avg_cost_usd_per_case=0.0,
            results=[],
        )

    detected = sum(1 for r in results if r.detected)
    total_confirmed = sum(r.confirmed_count for r in results)
    total_fp = sum(r.false_positive_count for r in results)
    patched = sum(1 for r in results if r.patched_and_verified)
    avg_tokens = sum(r.total_tokens for r in results) / total
    avg_cost = sum(r.total_cost_usd for r in results) / total

    fp_rate = (total_fp / total_confirmed) if total_confirmed > 0 else 0.0
    return BenchmarkSummary(
        benchmark_name=benchmark_name,
        version_tag=version_tag,
        model_name=model_name,
        total_cases=total,
        detected_cases=detected,
        detection_rate=round(detected / total, 4),
        false_positive_rate=round(fp_rate, 4),
        patch_success_rate=round(patched / total, 4),
        avg_tokens_per_case=round(avg_tokens, 1),
        avg_cost_usd_per_case=round(avg_cost, 6),
        results=results,
    )


class ManifestSuiteRunner:
    """Loads local Docker benchmark manifests and runs web-vuln-agent across cases."""

    def __init__(self, traces_dir: Path = Path("traces/manifest")) -> None:
        self.traces_dir = traces_dir

    @staticmethod
    def load_manifest(manifest_path: Path) -> list[BenchmarkCase]:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        base_dir = manifest_path.parent
        cases: list[BenchmarkCase] = []
        for entry in raw.get("cases", []):
            repo_rel = Path(entry["repo_path"])
            repo_abs = repo_rel if repo_rel.is_absolute() else (base_dir / repo_rel).resolve()
            cases.append(
                BenchmarkCase(
                    case_id=str(entry["case_id"]),
                    repo_path=repo_abs,
                    expected_vuln_type=VulnType(str(entry["expected_vuln_type"]).lower()),
                    dockerfile=str(entry.get("dockerfile", "Dockerfile")),
                    oracle_context=dict(entry.get("oracle_context", {})),
                    identities=dict(entry.get("identities", {})),
                    smoke_requests=list(entry.get("smoke_requests", [])),
                    test_command=str(entry.get("test_command", "")),
                    base_url=entry.get("base_url"),
                    metadata=dict(entry.get("metadata", {})),
                )
            )
        return cases

    async def evaluate_case(
        self,
        case: BenchmarkCase,
        llm: LLMClientProtocol,
        *,
        run_patch: bool = True,
    ) -> CaseRunResult:
        trace_path = self.traces_dir / f"{case.case_id}.jsonl"
        tracer = ExecutionTracer(run_id=f"suite-{case.case_id}", trace_path=trace_path)
        sandbox_svc = SandboxToolService(
            base_url_override=case.base_url,
            identities=case.identities or None,
        )

        tokens_before = llm.total_usage.total_tokens
        cost_before = llm.total_usage.cost_usd
        try:
            if not case.base_url:
                await sandbox_svc.start_app(str(case.repo_path), dockerfile=case.dockerfile)
            orchestrator = AuditOrchestrator(
                repo_path=case.repo_path,
                llm=llm,
                sandbox_service=sandbox_svc,
                tracer=tracer,
                config=OrchestratorConfig(
                    run_patch=run_patch,
                    oracle_context=case.oracle_context,
                    identities=case.identities,
                    smoke_requests=case.smoke_requests,
                    test_command=case.test_command,
                ),
            )
            state = await orchestrator.run()
            confirmed_types = [v.hypothesis.vuln_type for v in state.confirmed_vulns]
            detected = case.expected_vuln_type in confirmed_types
            fp_count = sum(1 for vt in confirmed_types if vt != case.expected_vuln_type)
            patched_ok = any(
                v.hypothesis.vuln_type == case.expected_vuln_type
                and v.patch is not None
                and v.patch.poc_blocked
                and v.patch.tests_passed
                for v in state.confirmed_vulns
            )
            return CaseRunResult(
                case_id=case.case_id,
                expected_vuln_type=case.expected_vuln_type.value,
                detected=detected,
                confirmed_count=len(state.confirmed_vulns),
                false_positive_count=fp_count,
                rejected_count=len(state.rejected_hypotheses),
                patched_and_verified=patched_ok,
                total_tokens=llm.total_usage.total_tokens - tokens_before,
                total_cost_usd=round(llm.total_usage.cost_usd - cost_before, 6),
                trace_path=str(trace_path),
            )
        except Exception as exc:
            tracer.record(
                actor="manifest_runner",
                event_type="error",
                status="failed",
                error=str(exc),
            )
            return CaseRunResult(
                case_id=case.case_id,
                expected_vuln_type=case.expected_vuln_type.value,
                detected=False,
                confirmed_count=0,
                false_positive_count=0,
                rejected_count=0,
                patched_and_verified=False,
                total_tokens=llm.total_usage.total_tokens - tokens_before,
                total_cost_usd=round(llm.total_usage.cost_usd - cost_before, 6),
                trace_path=str(trace_path),
                error=str(exc),
            )
        finally:
            await sandbox_svc.stop_app()

    async def run_suite(
        self,
        cases: list[BenchmarkCase],
        llm: LLMClientProtocol,
        *,
        version_tag: str = "V0",
        run_patch: bool = True,
        benchmark_name: str = "LocalManifestSuite",
    ) -> BenchmarkSummary:
        results: list[CaseRunResult] = []
        for case in cases:
            results.append(await self.evaluate_case(case, llm, run_patch=run_patch))
        return summarize_results(benchmark_name, version_tag, llm.model_name, results)
