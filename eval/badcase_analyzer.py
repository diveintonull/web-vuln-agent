"""Automated bad-case taxonomy clustering (E1-E5) over JSONL execution traces."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from web_vuln_agent.llm.tracer import TraceEvent, load_trace
from web_vuln_agent.models import BadCaseCategory


@dataclass
class BadCaseFinding:
    trace_file: str
    run_id: str
    category: BadCaseCategory
    reason: str


@dataclass
class BadCaseReport:
    total_traces: int
    total_findings: int
    counts: dict[str, int] = field(default_factory=dict)
    percentages: dict[str, float] = field(default_factory=dict)
    findings: list[BadCaseFinding] = field(default_factory=list)


class BadCaseAnalyzer:
    """Classifies execution trace anomalies into actionable E1-E5 failure categories."""

    def analyze_events(self, events: list[TraceEvent], trace_label: str) -> list[BadCaseFinding]:
        if not events:
            return []

        run_id = events[0].run_id
        findings: list[BadCaseFinding] = []

        # E2_ENV_BOOT_FAIL: Sandbox boot, Docker build, or health check timeout error
        for ev in events:
            err_lower = ev.error.lower()
            if ev.status == "failed" and any(
                kw in err_lower
                for kw in ("dockerfile", "sandbox", "health check", "container", "docker")
            ):
                findings.append(
                    BadCaseFinding(
                        trace_file=trace_label,
                        run_id=run_id,
                        category=BadCaseCategory.E2_ENV_BOOT_FAIL,
                        reason=ev.error[:200],
                    )
                )
                break

        # E1_SLICE_MISS: Shallow slice (chain_len <= 1) without confirming any vulnerability
        slice_events = [
            e for e in events if e.tool_name == "code_server.get_slice"
        ]
        confirmed_events = [
            e for e in events if e.event_type == "oracle_verdict" and e.status == "confirmed"
        ]
        shallow_slices = [
            e for e in slice_events if int(e.result_summary.get("chain_len", 0)) <= 1
        ]
        if slice_events and len(shallow_slices) == len(slice_events) and not confirmed_events:
            findings.append(
                BadCaseFinding(
                    trace_file=trace_label,
                    run_id=run_id,
                    category=BadCaseCategory.E1_SLICE_MISS,
                    reason=(
                        f"All {len(slice_events)} route slices had chain_len <= 1 with 0 confirmed "
                        "findings (likely missed cross-file call or middleware)."
                    ),
                )
            )

        # E3_EXPLOIT_LOOP: Repeated identical http_probe payloads without confirmation
        probe_signatures: Counter[str] = Counter()
        loop_flagged = False
        for ev in events:
            if ev.metadata.get("loop_detected"):
                loop_flagged = True
            if ev.tool_name == "sandbox_server.http_probe":
                sig = json.dumps(ev.arguments, sort_keys=True)
                probe_signatures[sig] += 1
        repeated = [(sig, cnt) for sig, cnt in probe_signatures.items() if cnt >= 2]
        if (loop_flagged or repeated) and not confirmed_events:
            top_cnt = max((cnt for _, cnt in repeated), default=2)
            findings.append(
                BadCaseFinding(
                    trace_file=trace_label,
                    run_id=run_id,
                    category=BadCaseCategory.E3_EXPLOIT_LOOP,
                    reason=(
                        f"Verifier repeated identical probe payload {top_cnt}x without progress."
                    ),
                )
            )

        # E4_FALSE_POSITIVE: Static hypothesis rejected by DeterministicOracle
        rejected_oracles = [
            e for e in events if e.event_type == "oracle_verdict" and e.status == "rejected"
        ]
        if rejected_oracles:
            findings.append(
                BadCaseFinding(
                    trace_file=trace_label,
                    run_id=run_id,
                    category=BadCaseCategory.E4_FALSE_POSITIVE,
                    reason=(
                        f"Oracle intercepted {len(rejected_oracles)} unconfirmed/false-positive "
                        "probe verdict(s)."
                    ),
                )
            )

        # E5_PATCH_REGRESSION: Patch failed dual regression (broke tests or didn't block PoC)
        for ev in events:
            if ev.event_type == "patch_result" and ev.status == "regression_failed":
                poc_ok = ev.result_summary.get("poc_blocked")
                tests_ok = ev.result_summary.get("tests_passed")
                findings.append(
                    BadCaseFinding(
                        trace_file=trace_label,
                        run_id=run_id,
                        category=BadCaseCategory.E5_PATCH_REGRESSION,
                        reason=(
                            f"Patch regression failed "
                            f"(poc_blocked={poc_ok}, tests_passed={tests_ok})."
                        ),
                    )
                )
                break

        return findings

    def analyze_directory(self, traces_dir: Path) -> BadCaseReport:
        """Scan all *.jsonl trace files in a directory and aggregate E1-E5 distribution."""
        trace_files = sorted(traces_dir.rglob("*.jsonl")) if traces_dir.is_dir() else []
        all_findings: list[BadCaseFinding] = []
        for path in trace_files:
            events = load_trace(path)
            all_findings.extend(self.analyze_events(events, str(path.name)))

        counts: dict[str, int] = {cat.value: 0 for cat in BadCaseCategory}
        for finding in all_findings:
            counts[finding.category.value] += 1

        total_findings = len(all_findings)
        percentages: dict[str, float] = {
            cat: round((cnt / total_findings) * 100.0, 1) if total_findings > 0 else 0.0
            for cat, cnt in counts.items()
        }
        return BadCaseReport(
            total_traces=len(trace_files),
            total_findings=total_findings,
            counts=counts,
            percentages=percentages,
            findings=all_findings,
        )

    @staticmethod
    def render_markdown(report: BadCaseReport) -> str:
        lines = [
            "# Bad Case Taxonomy Report (E1–E5)",
            "",
            f"- Traces analyzed: **{report.total_traces}**",
            f"- Total categorized failure signals: **{report.total_findings}**",
            "",
            "| Category | Count | Share (%) |",
            "| :--- | ---: | ---: |",
        ]
        for cat in BadCaseCategory:
            lines.append(
                f"| `{cat.value}` | {report.counts.get(cat.value, 0)} | "
                f"{report.percentages.get(cat.value, 0.0):.1f}% |"
            )
        return "\n".join(lines) + "\n"
