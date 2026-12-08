"""Repository-owned CTF skills, loaded on demand without executing their contents."""
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from ctf_tool.base import CtfBaseTool, ToolResult

# 技能目录按大类分：skills/<大类>/<技能名>/SKILL.md
SKILL_ROOT = Path(__file__).resolve().parents[1] / "skills"


def _front_matter(path: Path, key: str) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{key}:"):
            return line[len(key) + 1:].strip()
    return ""


def skill_name(path: Path) -> str:
    """技能名优先取 front-matter 的 ``name``，没有则用目录名。"""
    return _front_matter(path, "name") or path.parent.name


def skill_paths() -> dict[str, Path]:
    """name -> SKILL.md 路径。大类目录只用于展示，技能名保持全局唯一。"""
    return {skill_name(path): path for path in sorted(SKILL_ROOT.glob("*/*/SKILL.md"))}


def skill_catalog() -> str:
    rows = []
    for path in sorted(SKILL_ROOT.glob("*/*/SKILL.md")):
        rows.append(f"- {skill_name(path)}（{path.parent.parent.name}）: {_front_matter(path, 'description')}")
    return "\n".join(rows)


class SkillArgs(BaseModel):
    name: str = Field(description="技能目录中的完整名称，如 sql-injection")


class ReadSkillTool(CtfBaseTool):
    name = "read_skill"
    description = "读取项目内的 CTF Web 技能；按题目线索选择，不访问网络，不执行命令。"
    args_schema = SkillArgs

    def run(self, **kwargs: Any) -> ToolResult:
        name = self.args_schema(**kwargs).name
        # Exact directory-name allowlist also prevents traversal and absolute paths.
        allowed = skill_paths()
        if name not in allowed:
            return ToolResult(ok=False, error="未知技能；可用技能：\n" + skill_catalog())
        return ToolResult(ok=True, output=allowed[name].read_text(encoding="utf-8"))
