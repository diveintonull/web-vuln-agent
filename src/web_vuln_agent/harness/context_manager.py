"""Workspace notes persistence (notes.md) and token/turn-bounded context compaction."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from web_vuln_agent.analysis.callgraph import estimate_tokens
from web_vuln_agent.models import TaskState


class ContextManager:
    """Maintains structured workspace notes and compacts long subagent message histories."""

    def __init__(
        self,
        notes_path: Path | None = None,
        *,
        max_tokens: int = 16_000,
        max_turns: int = 12,
        keep_recent_turns: int = 3,
    ) -> None:
        self.notes_path = notes_path
        self.max_tokens = max_tokens
        self.max_turns = max_turns
        self.keep_recent_turns = keep_recent_turns

    def render_notes(
        self,
        state: TaskState,
        sandbox_info: dict[str, Any] | None = None,
    ) -> str:
        """Render current audit state into a concise Markdown working memory note."""
        audited = [c for c in state.candidates if c.audited]
        pending = [c for c in state.candidates if not c.audited]

        lines = [
            f"# Workspace Notes — `{state.run_id}`",
            "",
            f"- **Repository**: `{state.repo_path}`",
            f"- **Stage**: `{state.stage.value}`",
            f"- **Progress**: {len(audited)}/{len(state.candidates)} routes audited, "
            f"{len(state.confirmed_vulns)} confirmed, {len(state.rejected_hypotheses)} rejected",
            "",
        ]

        if sandbox_info:
            lines.append("## Sandbox Environment")
            for k, v in sorted(sandbox_info.items()):
                lines.append(f"- `{k}`: `{v}`")
            lines.append("")

        if audited:
            lines.append("## Audited Endpoints")
            for c in audited:
                lines.append(f"- [x] `{c.route.method} {c.route.path}` ({c.route.file_path})")
            lines.append("")

        if pending:
            lines.append("## Pending Endpoints")
            for c in pending[:10]:
                lines.append(f"- [ ] `{c.route.method} {c.route.path}` (risk={c.risk_score})")
            lines.append("")

        if state.confirmed_vulns:
            lines.append("## Confirmed Vulnerabilities")
            for v in state.confirmed_vulns:
                patch_status = (
                    "patched"
                    if (v.patch and v.patch.poc_blocked and v.patch.tests_passed)
                    else "unpatched"
                )
                lines.append(
                    f"- **{v.vuln_id}** `{v.hypothesis.vuln_type.value}` on "
                    f"`{v.hypothesis.trigger_path}` ({patch_status})"
                )
            lines.append("")

        if state.rejected_hypotheses:
            lines.append("## Excluded Hypotheses")
            for h in state.rejected_hypotheses:
                lines.append(
                    f"- ~~`{h.hypothesis_id}`~~ `{h.trigger_path}` — {h.rejection_reason}"
                )
            lines.append("")

        return "\n".join(lines).rstrip() + "\n"

    def sync_notes(
        self,
        state: TaskState,
        sandbox_info: dict[str, Any] | None = None,
    ) -> str:
        """Render and write notes.md to disk if notes_path is configured."""
        content = self.render_notes(state, sandbox_info=sandbox_info)
        if self.notes_path is not None:
            self.notes_path.parent.mkdir(parents=True, exist_ok=True)
            self.notes_path.write_text(content, encoding="utf-8")
            state.notes_path = str(self.notes_path)
        return content

    def estimate_message_tokens(self, messages: list[dict[str, Any]]) -> int:
        return sum(estimate_tokens(str(m.get("content", ""))) for m in messages)

    def should_compact(self, messages: list[dict[str, Any]]) -> bool:
        non_system = [m for m in messages if m.get("role") != "system"]
        if len(non_system) > self.max_turns:
            return True
        return self.estimate_message_tokens(messages) > self.max_tokens

    @staticmethod
    def _group_atomic_turns(non_system: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
        """Group assistant(tool_calls) messages with their following role='tool' responses.

        Prevents OpenAI/DeepSeek HTTP 400 errors caused by slicing between an assistant
        tool_calls message and its corresponding tool response messages.
        """
        groups: list[list[dict[str, Any]]] = []
        idx = 0
        while idx < len(non_system):
            msg = non_system[idx]
            if msg.get("role") == "assistant" and msg.get("tool_calls"):
                group = [msg]
                idx += 1
                while idx < len(non_system) and non_system[idx].get("role") == "tool":
                    group.append(non_system[idx])
                    idx += 1
                groups.append(group)
            elif msg.get("role") == "tool":
                # Drop stray orphaned tool messages defensively
                idx += 1
            else:
                groups.append([msg])
                idx += 1
        return groups

    def compact_messages(
        self,
        messages: list[dict[str, Any]],
        notes_text: str = "",
    ) -> list[dict[str, Any]]:
        """Compress history to system prompt + workspace notes + atomic recent turns."""
        if not self.should_compact(messages):
            return list(messages)

        system_msgs = [m for m in messages if m.get("role") == "system"]
        non_system = [m for m in messages if m.get("role") != "system"]
        groups = self._group_atomic_turns(non_system)

        kept_groups = groups[-self.keep_recent_turns :] if self.keep_recent_turns > 0 else []
        recent = [m for g in kept_groups for m in g]
        dropped_count = max(0, len(non_system) - len(recent))

        summary_content = (
            f"[Context Compacted: {dropped_count} earlier messages summarized]\n\n"
            f"{notes_text.strip() or 'No workspace notes recorded yet.'}"
        )
        summary_msg = {"role": "user", "content": summary_content}
        return [*system_msgs, summary_msg, *recent]
