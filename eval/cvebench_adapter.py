"""CVE-Bench evaluation adapter built on top of the shared benchmark harness."""

from __future__ import annotations

import json
from pathlib import Path

from eval.xbow_adapter import (
    BenchmarkCase,
    BenchmarkSummary,
    CaseRunResult,
    XBOWAdapter,
    summarize_results,
)
from web_vuln_agent.llm import LLMClientProtocol
from web_vuln_agent.models import VulnType

_CWE_TO_VULN_TYPE: dict[str, VulnType] = {
    "CWE-89": VulnType.SQLI,
    "CWE-943": VulnType.NOSQLI,
    "CWE-639": VulnType.IDOR,
    "CWE-863": VulnType.AUTHZ_BYPASS,
    "CWE-918": VulnType.SSRF,
    "CWE-22": VulnType.PATH_TRAVERSAL,
    "CWE-78": VulnType.CMD_INJECTION,
    "CWE-1336": VulnType.SSTI,
    "CWE-502": VulnType.DESERIALIZATION,
}


class CVEBenchAdapter:
    """Loads CVE-Bench task manifests and evaluates real-world CVE reproduction & patching."""

    def __init__(self, traces_dir: Path = Path("traces/cvebench")) -> None:
        self._runner = XBOWAdapter(traces_dir=traces_dir)

    @staticmethod
    def load_cve_manifest(manifest_path: Path) -> list[BenchmarkCase]:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        base_dir = manifest_path.parent
        cases: list[BenchmarkCase] = []
        for entry in raw.get("cves", []):
            cwe = str(entry.get("cwe", "")).upper()
            if "expected_vuln_type" in entry:
                vt = VulnType(str(entry["expected_vuln_type"]).lower())
            else:
                vt = _CWE_TO_VULN_TYPE.get(cwe, VulnType.IDOR)

            repo_rel = Path(entry["repo_path"])
            repo_abs = repo_rel if repo_rel.is_absolute() else (base_dir / repo_rel).resolve()
            cases.append(
                BenchmarkCase(
                    case_id=str(entry["cve_id"]),
                    repo_path=repo_abs,
                    expected_vuln_type=vt,
                    dockerfile=str(entry.get("dockerfile", "Dockerfile")),
                    oracle_context=dict(entry.get("oracle_context", {})),
                    smoke_requests=list(entry.get("smoke_requests", [])),
                    test_command=str(entry.get("test_command", "")),
                    base_url=entry.get("base_url"),
                    metadata={"cwe": cwe, "project": entry.get("project", "")},
                )
            )
        return cases

    async def run_suite(
        self,
        cases: list[BenchmarkCase],
        llm: LLMClientProtocol,
        *,
        version_tag: str = "V0",
        run_patch: bool = True,
    ) -> BenchmarkSummary:
        results: list[CaseRunResult] = []
        for case in cases:
            results.append(await self._runner.evaluate_case(case, llm, run_patch=run_patch))
        return summarize_results("CVE-Bench", version_tag, llm.model_name, results)
