"""Git diff incremental impact analyzer mapping PR changes to impacted HTTP routes."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from web_vuln_agent.analysis.callgraph import CallGraphSlicer, RepositoryIndex
from web_vuln_agent.models import CandidateTarget

_DIFF_FILE_RE = re.compile(r"^\+\+\+ b/(.+)$")
_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


@dataclass
class DiffChange:
    file_path: str
    changed_lines: set[int] = field(default_factory=set)


def parse_unified_diff(diff_text: str) -> list[DiffChange]:
    """Parse unified git diff output into per-file modified line numbers."""
    changes_by_file: dict[str, set[int]] = {}
    current_file: str | None = None
    current_line = 0

    for line in diff_text.splitlines():
        file_match = _DIFF_FILE_RE.match(line)
        if file_match:
            current_file = file_match.group(1).strip()
            changes_by_file.setdefault(current_file, set())
            continue

        hunk_match = _HUNK_HEADER_RE.match(line)
        if hunk_match and current_file is not None:
            current_line = int(hunk_match.group(1))
            count = int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
            if count == 0:
                # Pure deletion hunk still touches the surrounding anchor line
                changes_by_file[current_file].add(max(1, current_line))
            continue

        if current_file is None:
            continue

        if line.startswith("+") and not line.startswith("+++"):
            changes_by_file[current_file].add(current_line)
            current_line += 1
        elif line.startswith("-") and not line.startswith("---"):
            changes_by_file[current_file].add(max(1, current_line))
        elif line.startswith(" "):
            current_line += 1

    return [
        DiffChange(file_path=fp, changed_lines=lines)
        for fp, lines in changes_by_file.items()
    ]


class DiffImpactAnalyzer:
    """Computes the subset of CandidateTargets reachable from files/functions changed in a PR."""

    def __init__(
        self,
        index: RepositoryIndex,
        slicer: CallGraphSlicer | None = None,
    ) -> None:
        self.index = index
        self.slicer = slicer or CallGraphSlicer(index)

    @staticmethod
    def get_git_diff(repo_path: Path, base_ref: str = "main", head_ref: str = "HEAD") -> str:
        """Obtain unified diff between base_ref and head_ref via git."""
        for spec in (f"{base_ref}...{head_ref}", f"{base_ref}..{head_ref}"):
            proc = subprocess.run(
                ["git", "diff", "--unified=0", spec],
                cwd=str(repo_path),
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                return proc.stdout
        return ""

    def find_changed_symbols(self, diff_text: str) -> tuple[set[str], set[str]]:
        """Return (changed_function_keys, changed_file_paths) from unified diff text."""
        changes = parse_unified_diff(diff_text)
        changed_files: set[str] = set()
        changed_fn_keys: set[str] = set()

        for change in changes:
            rel = change.file_path.replace("\\", "/")
            changed_files.add(rel)
            parsed = self.index.files.get(rel)
            if parsed is None:
                continue
            for fn in parsed.functions:
                if any(fn.start_line <= ln <= fn.end_line for ln in change.changed_lines):
                    changed_fn_keys.add(f"{rel}::{fn.qualname}")

        return changed_fn_keys, changed_files

    def find_impacted_targets(
        self,
        diff_text: str,
        max_depth: int = 4,
    ) -> list[CandidateTarget]:
        """Return risk-sorted CandidateTargets whose call slice touches changed symbols/files."""
        changed_fn_keys, changed_files = self.find_changed_symbols(diff_text)
        if not changed_files:
            return []

        all_targets = self.slicer.build_candidate_targets(max_depth=max_depth)
        impacted: list[CandidateTarget] = []

        for target in all_targets:
            call_slice = self.slicer.slice_route(target.route, max_depth=max_depth)
            chain_set = set(call_slice.chain)
            if changed_fn_keys & chain_set:
                impacted.append(target)
                continue
            # Fallback if a top-level declaration/config in an included file changed
            if not changed_fn_keys and (changed_files & set(call_slice.files_included)):
                impacted.append(target)

        return impacted
