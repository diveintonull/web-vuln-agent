"""Audit report renderers (Markdown reports and GitHub PR review artifacts)."""

from web_vuln_agent.reporting.report_md import render_markdown_report, write_markdown_report

__all__ = [
    "render_markdown_report",
    "write_markdown_report",
]
