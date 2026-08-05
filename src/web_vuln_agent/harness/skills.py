"""Skill loader mapping vulnerability classes to specialized audit playbooks."""

from __future__ import annotations

from pathlib import Path

from web_vuln_agent.models import VulnType

_VULN_TO_SKILL_FILE: dict[VulnType, str] = {
    VulnType.IDOR: "idor_authz.md",
    VulnType.AUTHZ_BYPASS: "idor_authz.md",
    VulnType.SQLI: "sqli_nosqli.md",
    VulnType.NOSQLI: "sqli_nosqli.md",
    VulnType.SSRF: "ssrf_path_traversal.md",
    VulnType.PATH_TRAVERSAL: "ssrf_path_traversal.md",
    VulnType.CMD_INJECTION: "cmd_template_inj.md",
    VulnType.SSTI: "cmd_template_inj.md",
    VulnType.DESERIALIZATION: "cmd_template_inj.md",
}


class SkillLoader:
    """Dynamically loads audit methodology skills from configs/skills/*.md."""

    def __init__(self, skills_dir: Path | None = None) -> None:
        if skills_dir is not None:
            self.skills_dir = skills_dir
        else:
            # Default relative to repository root or CWD
            pkg_root = Path(__file__).resolve().parents[3]
            candidate = pkg_root / "configs" / "skills"
            self.skills_dir = candidate if candidate.is_dir() else Path("configs/skills")

    def load_for_vuln_types(self, vuln_types: list[VulnType]) -> str:
        """Load and deduplicate skills matching a target's suspected vulnerability types."""
        seen_files: list[str] = []
        for vt in vuln_types:
            fname = _VULN_TO_SKILL_FILE.get(vt)
            if fname and fname not in seen_files:
                seen_files.append(fname)

        if not seen_files:
            seen_files = ["idor_authz.md"]

        chunks: list[str] = []
        for fname in seen_files:
            path = self.skills_dir / fname
            if path.is_file():
                chunks.append(path.read_text(encoding="utf-8").strip())
        return "\n\n---\n\n".join(chunks)

    def available_skills(self) -> list[str]:
        if not self.skills_dir.is_dir():
            return []
        return sorted(p.name for p in self.skills_dir.glob("*.md"))
