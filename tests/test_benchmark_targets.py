"""Tests validating the multi-language benchmark suite manifest and cross-file slicing."""

from __future__ import annotations

from pathlib import Path

from eval.manifest_runner import ManifestSuiteRunner
from web_vuln_agent.analysis import CallGraphSlicer, RepositoryIndex
from web_vuln_agent.models import VulnType


def test_multilang_benchmark_manifest_loads_all_8_cases() -> None:
    manifest = Path("benchmarks/manifest.json")
    cases = ManifestSuiteRunner.load_manifest(manifest)
    assert len(cases) == 8
    for case in cases:
        assert case.repo_path.is_dir(), f"Missing target repo: {case.repo_path}"
        assert (case.repo_path / case.dockerfile).is_file()

    expected_types = {c.expected_vuln_type for c in cases}
    assert {
        VulnType.IDOR,
        VulnType.SQLI,
        VulnType.SSRF,
        VulnType.PATH_TRAVERSAL,
        VulnType.SSTI,
        VulnType.CMD_INJECTION,
    } <= expected_types


def test_static_slicing_across_fastapi_go_gin_and_express_targets() -> None:
    # 1. FastAPI target (Depends auth + Path Traversal + SSTI)
    fa_idx = RepositoryIndex(Path("benchmarks/targets/fastapi_files")).build()
    fa_slicer = CallGraphSlicer(fa_idx)
    fa_targets = {t.route.path: t for t in fa_slicer.build_candidate_targets()}
    assert VulnType.SSTI in fa_targets["/api/v1/greet"].suspected_vuln_types
    assert VulnType.PATH_TRAVERSAL in fa_targets["/api/v1/files/read"].suspected_vuln_types
    assert fa_targets["/api/v1/greet"].has_auth is True

    # 2. Go Gin target (cross-file main.go -> handlers/ops.go -> services/ops_service.go)
    go_idx = RepositoryIndex(Path("benchmarks/targets/go_gin_ops")).build()
    go_slicer = CallGraphSlicer(go_idx)
    go_targets = {t.route.path: t for t in go_slicer.build_candidate_targets()}
    assert VulnType.CMD_INJECTION in go_targets["/api/v1/diag/ping"].suspected_vuln_types
    assert VulnType.IDOR in go_targets["/api/v1/tickets/:ticket_id"].suspected_vuln_types
    ping_slice = go_slicer.slice_route(go_targets["/api/v1/diag/ping"].route)
    assert "handlers/ops.go::DiagPing" in ping_slice.chain
    assert "services/ops_service.go::RunHostCheck" in ping_slice.chain

    # 3. Express JS target (cross-file routes/webhooks.js -> services/fetch_service.js)
    js_idx = RepositoryIndex(Path("benchmarks/targets/express_webhooks")).build()
    js_slicer = CallGraphSlicer(js_idx)
    js_targets = {t.route.path: t for t in js_slicer.build_candidate_targets()}
    assert VulnType.SSRF in js_targets["/test"].suspected_vuln_types
    assert VulnType.PATH_TRAVERSAL in js_targets["/template"].suspected_vuln_types
    ssrf_slice = js_slicer.slice_route(js_targets["/test"].route)
    assert "routes/webhooks.js::handleWebhookTest" in ssrf_slice.chain
    assert "services/fetch_service.js::probeWebhookEndpoint" in ssrf_slice.chain
