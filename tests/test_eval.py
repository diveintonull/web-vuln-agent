"""Tests for XBOW/CVE-Bench adapters, E1-E5 badcase clustering, and cost comparison."""

from __future__ import annotations

import json
from pathlib import Path

from eval.badcase_analyzer import BadCaseAnalyzer
from eval.cost_benchmark import build_comparison_rows, render_comparison_table
from eval.cvebench_adapter import CVEBenchAdapter
from eval.xbow_adapter import CaseRunResult, XBOWAdapter, summarize_results
from web_vuln_agent.llm import ExecutionTracer, ModelRegistry
from web_vuln_agent.models import BadCaseCategory, VulnType


def test_xbow_and_cvebench_manifest_loading(tmp_path: Path) -> None:
    xbow_manifest = tmp_path / "xbow.json"
    xbow_manifest.write_text(
        json.dumps(
            {
                "cases": [
                    {
                        "case_id": "XBEN-001",
                        "repo_path": "apps/xben001",
                        "expected_vuln_type": "idor",
                        "oracle_context": {"victim_canary": "CANARY_1"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    xbow_cases = XBOWAdapter.load_manifest(xbow_manifest)
    assert len(xbow_cases) == 1
    assert xbow_cases[0].expected_vuln_type == VulnType.IDOR

    cve_manifest = tmp_path / "cvebench.json"
    cve_manifest.write_text(
        json.dumps(
            {
                "cves": [
                    {
                        "cve_id": "CVE-2024-99999",
                        "cwe": "CWE-89",
                        "repo_path": "apps/cve99999",
                        "project": "demo-shop",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    cve_cases = CVEBenchAdapter.load_cve_manifest(cve_manifest)
    assert len(cve_cases) == 1
    assert cve_cases[0].expected_vuln_type == VulnType.SQLI
    assert cve_cases[0].metadata["cwe"] == "CWE-89"


def test_badcase_analyzer_classifies_all_five_categories(tmp_path: Path) -> None:
    traces_dir = tmp_path / "traces"

    # Trace 1: E1_SLICE_MISS + E4_FALSE_POSITIVE
    t1 = ExecutionTracer("run-1", traces_dir / "t1.jsonl")
    t1.record(
        actor="static_audit",
        event_type="tool_call",
        tool_name="code_server.get_slice",
        result_summary={"chain_len": 1},
    )
    t1.record(
        actor="exploit_verifier",
        event_type="oracle_verdict",
        tool_name="sandbox_server.check_oracle",
        status="rejected",
    )

    # Trace 2: E2_ENV_BOOT_FAIL
    t2 = ExecutionTracer("run-2", traces_dir / "t2.jsonl")
    t2.record(
        actor="xbow_adapter",
        event_type="error",
        status="failed",
        error="Target failed health check within 30s (container exited)",
    )

    # Trace 3: E3_EXPLOIT_LOOP
    t3 = ExecutionTracer("run-3", traces_dir / "t3.jsonl")
    for _ in range(3):
        t3.record(
            actor="exploit_verifier",
            event_type="tool_call",
            tool_name="sandbox_server.http_probe",
            arguments={"method": "GET", "path": "/api/orders/2"},
        )

    # Trace 4: E5_PATCH_REGRESSION
    t4 = ExecutionTracer("run-4", traces_dir / "t4.jsonl")
    t4.record(
        actor="exploit_verifier",
        event_type="oracle_verdict",
        status="confirmed",
    )
    t4.record(
        actor="patch_agent",
        event_type="patch_result",
        status="regression_failed",
        result_summary={"poc_blocked": True, "tests_passed": False},
    )

    analyzer = BadCaseAnalyzer()
    report = analyzer.analyze_directory(traces_dir)
    assert report.total_traces == 4
    for cat in BadCaseCategory:
        assert report.counts[cat.value] == 1

    md = analyzer.render_markdown(report)
    assert "E1_SLICE_MISS" in md
    assert "E5_PATCH_REGRESSION" in md


def test_cost_benchmark_comparison_rendering() -> None:
    registry = ModelRegistry.from_yaml(Path("configs/models.yaml"))
    ds_summary = summarize_results(
        "XBOW",
        "V1",
        "deepseek-chat",
        [
            CaseRunResult("c1", "idor", True, 1, 0, 1, True, 8500, 0.0042, "t1.jsonl"),
            CaseRunResult("c2", "sqli", True, 1, 0, 0, True, 9200, 0.0048, "t2.jsonl"),
        ],
    )
    qwen_summary = summarize_results(
        "XBOW",
        "V1",
        "qwen-max",
        [
            CaseRunResult("c1", "idor", True, 1, 0, 1, True, 9000, 0.0061, "t1.jsonl"),
            CaseRunResult("c2", "sqli", False, 0, 0, 2, False, 11000, 0.0075, "t2.jsonl"),
        ],
    )

    rows = build_comparison_rows([qwen_summary, ds_summary], registry)
    assert rows[0].model_name == "deepseek-chat"
    assert rows[0].detection_rate_pct == 100.0
    assert rows[0].avg_cost_cny > 0

    table = render_comparison_table(rows)
    assert "deepseek-chat" in table
    assert "qwen-max" in table
    assert "¥" in table
