"""Structured Markdown security audit report generator."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from web_vuln_agent.models import ConfirmedVuln, TaskState


def _format_curl(step: dict[str, Any], base_url: str = "http://127.0.0.1:5000") -> str:
    method = str(step.get("method", "GET")).upper()
    path = str(step.get("path", "/"))
    url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
    params = step.get("params") or {}
    if params:
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}{urlencode(params)}"
    parts = [f"curl -i -X {method}"]
    headers = step.get("headers") or {}
    for k, v in headers.items():
        parts.append(f"-H '{k}: {v}'")
    if step.get("json_body") is not None:
        parts.append("-H 'Content-Type: application/json'")
        parts.append(f"-d '{json.dumps(step['json_body'])}'")
    elif step.get("data"):
        parts.append(f"-d '{step['data']}'")
    parts.append(f"'{url}'")
    return " ".join(parts)


def _render_vuln_section(idx: int, vuln: ConfirmedVuln) -> str:
    h = vuln.hypothesis
    lines = [
        f"### {idx}. [{h.severity.value.upper()}] {h.title}",
        "",
        f"- **Vulnerability ID**: `{vuln.vuln_id}`",
        f"- **Category**: `{h.vuln_type.value}`",
        f"- **Confidence**: `{vuln.confidence.value}` (verified by `{vuln.oracle.oracle_type}`)",
        f"- **Location**: `{h.file_path}:{h.line}`",
        f"- **Endpoint**: `{h.trigger_path}`",
        "",
        f"**Summary**: {h.summary}",
        "",
        "#### Deterministic Oracle Evidence",
        f"> {vuln.oracle.evidence}",
        "",
    ]

    if vuln.poc_steps:
        lines.append("#### Reproducible PoC")
        lines.append("```bash")
        for step in vuln.poc_steps:
            lines.append(_format_curl(step))
        lines.append("```")
        lines.append("")

    if vuln.patch is not None:
        p = vuln.patch
        poc_badge = "PASS" if p.poc_blocked else "FAIL"
        test_badge = "PASS" if p.tests_passed else "FAIL"
        lines.extend(
            [
                "#### Minimal Patch & Dual Regression Verification",
                f"- **Applied**: `{p.applied}` | **PoC Blocked**: `{poc_badge}` | "
                f"**Regression Tests**: `{test_badge}`",
                "",
            ]
        )
        if p.diff:
            lines.extend(["```diff", p.diff.rstrip(), "```", ""])

    return "\n".join(lines)


def render_markdown_report(state: TaskState) -> str:
    """Render a full TaskState into a clean Markdown security audit report."""
    lines = [
        "# Security Audit Report — `web-vuln-agent`",
        "",
        "## Executive Summary",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Run ID | `{state.run_id}` |",
        f"| Repository | `{state.repo_path}` |",
        f"| Mode | `{state.mode}` |",
        f"| Final Stage | `{state.stage.value}` |",
        f"| Candidate Routes Audited | {len(state.candidates)} |",
        f"| Static Hypotheses | {len(state.hypotheses)} |",
        f"| **Confirmed Vulnerabilities** | **{len(state.confirmed_vulns)}** |",
        f"| Rejected (False Positives Filtered) | {len(state.rejected_hypotheses)} |",
        f"| Total Tokens | {state.total_tokens:,} |",
        f"| Estimated LLM Cost (USD) | \\${state.total_cost_usd:.4f} |",
        "",
        "## Confirmed Vulnerabilities",
        "",
    ]

    if not state.confirmed_vulns:
        lines.append("_No vulnerabilities were deterministically confirmed in this run._")
        lines.append("")
    else:
        for idx, vuln in enumerate(state.confirmed_vulns, start=1):
            lines.append(_render_vuln_section(idx, vuln))

    if state.rejected_hypotheses:
        lines.extend(
            [
                "## Rejected Hypotheses (Filtered by Oracle)",
                "",
                "| ID | Type | Route | Rejection Reason |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for hyp in state.rejected_hypotheses:
            reason = hyp.rejection_reason.replace("|", "\\|")
            lines.append(
                f"| `{hyp.hypothesis_id}` | `{hyp.vuln_type.value}` | "
                f"`{hyp.trigger_path}` | {reason} |"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def write_markdown_report(state: TaskState, output_path: Path) -> Path:
    """Write the rendered Markdown report to disk and return the output path."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_markdown_report(state), encoding="utf-8")
    return output_path
