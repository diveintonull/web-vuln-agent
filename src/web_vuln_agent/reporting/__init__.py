"""Audit report renderers (Markdown reports and GitHub PR review artifacts)."""

from web_vuln_agent.reporting.github_pr import (
    PRReviewComment,
    build_pr_review_payload,
    post_pr_review,
)
from web_vuln_agent.reporting.report_md import render_markdown_report, write_markdown_report
from web_vuln_agent.reporting.trace_viewer import (
    render_trace_html,
    summarize_trace,
    write_trace_html,
)

__all__ = [
    "PRReviewComment",
    "build_pr_review_payload",
    "post_pr_review",
    "render_markdown_report",
    "render_trace_html",
    "summarize_trace",
    "write_markdown_report",
    "write_trace_html",
]
