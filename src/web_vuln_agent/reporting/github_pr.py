"""GitHub PR review comment and patch suggestion generator for CI incremental audits."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

import httpx

from web_vuln_agent.models import ConfirmedVuln, TaskState


@dataclass
class PRReviewComment:
    path: str
    line: int
    body: str


def _render_inline_comment(vuln: ConfirmedVuln) -> PRReviewComment:
    h = vuln.hypothesis
    lines = [
        f"### [{h.severity.value.upper()}] {h.title} (`{h.vuln_type.value}`)",
        "",
        f"**Verified by Deterministic Oracle** (`{vuln.oracle.oracle_type}`):",
        f"> {vuln.oracle.evidence}",
        "",
        f"**Summary**: {h.summary}",
    ]
    if vuln.patch is not None and vuln.patch.diff:
        status = (
            "PoC blocked + regression tests passed"
            if (vuln.patch.poc_blocked and vuln.patch.tests_passed)
            else "needs manual review"
        )
        lines.extend(
            [
                "",
                f"**Suggested Minimal Fix** ({status}):",
                "```diff",
                vuln.patch.diff.rstrip(),
                "```",
            ]
        )
    return PRReviewComment(
        path=h.file_path,
        line=max(1, h.line),
        body="\n".join(lines),
    )


def build_pr_review_payload(state: TaskState) -> dict[str, Any]:
    """Build a GitHub Pull Request Review API payload from an incremental audit TaskState."""
    if not state.confirmed_vulns:
        summary = (
            "## `web-vuln-agent` Incremental PR Security Audit\n\n"
            f"- Impacted routes audited: **{len(state.candidates)}**\n"
            f"- Confirmed vulnerabilities: **0**\n"
            f"- False positives filtered by sandbox oracle: **{len(state.rejected_hypotheses)}**\n"
            "\nNo confirmed security regressions were detected in this PR."
        )
        return {
            "event": "COMMENT",
            "body": summary,
            "comments": [],
        }

    rows = []
    comments: list[dict[str, Any]] = []
    for vuln in state.confirmed_vulns:
        h = vuln.hypothesis
        patch_note = (
            "Auto-patch verified"
            if (vuln.patch and vuln.patch.poc_blocked and vuln.patch.tests_passed)
            else "Manual fix needed"
        )
        rows.append(
            f"| `{h.severity.value.upper()}` | `{h.vuln_type.value}` | "
            f"`{h.trigger_path}` | `{h.file_path}:{h.line}` | {patch_note} |"
        )
        inline = _render_inline_comment(vuln)
        comments.append(
            {
                "path": inline.path,
                "line": inline.line,
                "side": "RIGHT",
                "body": inline.body,
            }
        )

    summary = "\n".join(
        [
            "## `web-vuln-agent` Incremental PR Security Audit",
            "",
            f"Found **{len(state.confirmed_vulns)} confirmed vulnerability(ies)** "
            f"(filtered {len(state.rejected_hypotheses)} unconfirmed hypotheses).",
            "",
            "| Severity | Type | Endpoint | Location | Remediation |",
            "| :--- | :--- | :--- | :--- | :--- |",
            *rows,
        ]
    )
    return {
        "event": "REQUEST_CHANGES",
        "body": summary,
        "comments": comments,
    }


async def post_pr_review(
    repo_slug: str,
    pr_number: int,
    payload: dict[str, Any],
    *,
    token: str | None = None,
    api_base: str = "https://api.github.com",
) -> dict[str, Any]:
    """Post a pull request review payload to the GitHub REST API."""
    auth_token = token or os.environ.get("GITHUB_TOKEN", "")
    if not auth_token:
        raise ValueError("GITHUB_TOKEN is required to post GitHub PR reviews.")

    url = f"{api_base.rstrip('/')}/repos/{repo_slug}/pulls/{pr_number}/reviews"
    headers = {
        "Authorization": f"Bearer {auth_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(url, headers=headers, json=payload)
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()
        return data
