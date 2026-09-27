"""Execution trace summarizer and self-contained HTML timeline viewer."""

from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path
from typing import Any

from web_vuln_agent.llm.tracer import TraceEvent


def summarize_trace(events: list[TraceEvent]) -> dict[str, Any]:
    """Compute high-level telemetry summary from a list of TraceEvents."""
    tool_counts: Counter[str] = Counter()
    total_tokens = 0
    total_cost_usd = 0.0
    total_latency_ms = 0.0
    confirmed = 0
    rejected = 0
    guard_denied = 0

    for ev in events:
        if ev.tool_name:
            tool_counts[ev.tool_name] += 1
        total_tokens += ev.tokens
        total_cost_usd += ev.cost_usd
        total_latency_ms += ev.latency_ms
        if ev.event_type == "oracle_verdict":
            if ev.status == "confirmed":
                confirmed += 1
            elif ev.status == "rejected":
                rejected += 1
        if ev.metadata.get("guard_decision") == "deny" or ev.status == "denied":
            guard_denied += 1

    return {
        "run_id": events[0].run_id if events else "",
        "total_events": len(events),
        "total_tokens": total_tokens,
        "total_cost_usd": round(total_cost_usd, 6),
        "total_latency_ms": round(total_latency_ms, 2),
        "oracle_confirmed": confirmed,
        "oracle_rejected": rejected,
        "guard_denied": guard_denied,
        "tool_counts": dict(tool_counts.most_common()),
    }


def render_trace_html(events: list[TraceEvent]) -> str:
    """Render a standalone dark-mode HTML timeline visualizing agent & MCP execution."""
    summary = summarize_trace(events)
    rows_html: list[str] = []

    for ev in events:
        status_cls = {
            "confirmed": "badge-ok",
            "ok": "badge-ok",
            "rejected": "badge-warn",
            "warning": "badge-warn",
            "failed": "badge-err",
            "denied": "badge-err",
            "regression_failed": "badge-err",
        }.get(ev.status, "badge-info")

        detail_obj: dict[str, Any] = {}
        if ev.arguments:
            detail_obj["arguments"] = ev.arguments
        if ev.result_summary:
            detail_obj["result"] = ev.result_summary
        if ev.error:
            detail_obj["error"] = ev.error
        if ev.metadata:
            detail_obj["metadata"] = ev.metadata

        detail_json = html.escape(json.dumps(detail_obj, indent=2, ensure_ascii=False))
        rows_html.append(
            f"""
            <tr>
              <td class="mono">{ev.seq}</td>
              <td class="mono">{html.escape(ev.actor)}</td>
              <td class="mono">{html.escape(ev.event_type)}</td>
              <td class="mono">{html.escape(ev.tool_name or "-")}</td>
              <td><span class="badge {status_cls}">{html.escape(ev.status)}</span></td>
              <td class="num">{ev.latency_ms:.1f} ms</td>
              <td class="num">{ev.tokens:,}</td>
              <td><details><summary>inspect</summary><pre>{detail_json}</pre></details></td>
            </tr>
            """
        )

    run_id_esc = html.escape(str(summary["run_id"] or "unknown"))
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>web-vuln-agent Trace Timeline — {run_id_esc}</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0d1117; color: #e6edf3; margin: 0; padding: 24px;
    }}
    h1 {{ font-size: 20px; margin: 0 0 16px; color: #58a6ff; }}
    .cards {{ display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 20px; }}
    .card {{
      background: #161b22; border: 1px solid #30363d; border-radius: 8px;
      padding: 12px 16px; min-width: 140px;
    }}
    .card .label {{ font-size: 12px; color: #8b949e; }}
    .card .value {{ font-size: 18px; font-weight: 600; margin-top: 4px; }}
    table {{ width: 100%; border-collapse: collapse; background: #161b22; border-radius: 8px; }}
    th, td {{
      padding: 8px 10px; border-bottom: 1px solid #21262d; text-align: left; font-size: 13px;
      vertical-align: top;
    }}
    th {{ background: #1c2128; color: #8b949e; font-weight: 600; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
    .num {{ text-align: right; font-variant-numeric: tabular-nums; }}
    .badge {{ padding: 2px 8px; border-radius: 12px; font-size: 11px; font-weight: 600; }}
    .badge-ok {{ background: #1f6f3b; color: #aff5b4; }}
    .badge-warn {{ background: #6e4c13; color: #f8e3a1; }}
    .badge-err {{ background: #8e1519; color: #ffdcd7; }}
    .badge-info {{ background: #1f3b5c; color: #a5d6ff; }}
    pre {{
      margin: 6px 0 0; padding: 8px; background: #0d1117; border: 1px solid #30363d;
      border-radius: 6px; overflow-x: auto; max-width: 520px; font-size: 12px;
    }}
    summary {{ cursor: pointer; color: #58a6ff; }}
  </style>
</head>
<body>
  <h1>web-vuln-agent Execution Trace — <code>{run_id_esc}</code></h1>
  <div class="cards">
    <div class="card">
      <div class="label">Events</div>
      <div class="value">{summary["total_events"]}</div>
    </div>
    <div class="card">
      <div class="label">Oracle Confirmed</div>
      <div class="value">{summary["oracle_confirmed"]}</div>
    </div>
    <div class="card">
      <div class="label">Oracle Rejected</div>
      <div class="value">{summary["oracle_rejected"]}</div>
    </div>
    <div class="card">
      <div class="label">Total Tokens</div>
      <div class="value">{summary["total_tokens"]:,}</div>
    </div>
    <div class="card">
      <div class="label">Cost (USD)</div>
      <div class="value">${summary["total_cost_usd"]:.4f}</div>
    </div>
    <div class="card">
      <div class="label">Guard Denials</div>
      <div class="value">{summary["guard_denied"]}</div>
    </div>
  </div>
  <table>
    <thead>
      <tr>
        <th>#</th><th>Actor</th><th>Event</th><th>Tool</th>
        <th>Status</th><th>Latency</th><th>Tokens</th><th>Payload</th>
      </tr>
    </thead>
    <tbody>
      {"".join(rows_html)}
    </tbody>
  </table>
</body>
</html>
"""


def write_trace_html(events: list[TraceEvent], output_path: Path) -> Path:
    """Write standalone HTML timeline report to output_path."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_trace_html(events), encoding="utf-8")
    return output_path
