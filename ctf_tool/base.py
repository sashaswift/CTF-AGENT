"""统一工具基类。

所有工具都继承 CtfBaseTool，并提供：
- name：工具名称，LLM 通过该名称调用工具。
- description：自然语言说明，帮助 LLM 判断何时使用。
- args_schema：Pydantic 参数模型，描述工具参数。
- run：真正执行工具逻辑。
"""

from __future__ import annotations

import html
import re
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Type

from langchain_core.tools import StructuredTool
from pydantic import BaseModel, Field, field_validator

# 超长观察里"值得被模型看到"的行。历史回放只保留开头，若这些线索在正文末尾
# （Set-Cookie、源码里的 xor/base64、表单字段），模型永远看不到，只能按起手式脑补。
# 顺序即优先级：先给判定题型/密钥的关键函数，再给表单等通用线索。
_EXCERPT_PATTERNS = (
    r"Set-Cookie:[^\r\n]{0,200}",
    r"(?:xor_encrypt|base64_(?:en|de)code|setcookie|showpassword|encodedSecret|hex2bin|strrev)\b",
    r"(?:blacklist|denylist|whitelist|filter\w*)\s*=\s*(?:array\s*\(|\[)[^)\]]{0,160}",
    r"<\?php",
    r"<form\b[^>]{0,200}>[^\r\n]{0,260}",
    r"(?:name|action)\s*=\s*[\"'][^\"']{1,48}[\"']",
    r"flag\{[^}]{0,100}\}",
    r"(?:password|passwd|口令)[^\r\n]{0,80}",
)


def _clean_for_excerpt(text: str) -> str:
    """去掉源码高亮用的 span/br 和实体，避免摘要从半个标签中间开始。"""
    text = re.sub(r"</?span\b[^>]*>", "", text or "")
    text = re.sub(r"<br\s*/?>", " ", text)
    return html.unescape(text).replace("\xa0", " ")


def _key_excerpt(text: str, limit: int = 480) -> str:
    """从长文本中摘出关键片段，供观察开头展示（只影响提示词，不改原始数据）。"""
    text = _clean_for_excerpt(text)
    picked: List[str] = []
    seen: set[str] = set()
    used = 0
    covered_until = -1
    for pattern in _EXCERPT_PATTERNS:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            if match.start() < covered_until:
                continue  # 与已选片段重叠，换下一处，避免整段摘要都是同一句
            start = max(0, match.start() - 30)
            snippet = re.sub(r"\s+", " ", text[start:match.end() + 70]).strip()
            if not snippet:
                continue
            key = snippet[:48].lower()
            if key in seen:
                continue
            seen.add(key)
            covered_until = match.end() + 70
            snippet = snippet[:150]
            picked.append(snippet)
            used += len(snippet) + 3
            if used >= limit:
                break
        if used >= limit:
            break
    return " | ".join(picked)[:limit]


class ToolResult(BaseModel):
    """工具执行结果。"""

    ok: bool = Field(description="工具是否执行成功")
    output: str = Field(default="", description="标准输出或主要结果")
    error: str | None = Field(default=None, description="错误信息")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="扩展元数据")

    @field_validator("output", mode="before")
    @classmethod
    def _coerce_output(cls, value: Any) -> Any:
        # 执行器个别情况下可能返回 None（如子进程被中断），不能让 None 打崩工具。
        return value if value is not None else ""

    def to_observation(self, max_chars: int = 12000) -> str:
        """转为 ReAct observation 文本，并限制长度。

        超长时把"关键行"块放在**最前面**：``format_history`` 只回放观察开头，
        若 Set-Cookie / 源码关键函数落在正文末尾，模型就只剩起手式可以依赖了。
        原始 ``output`` 仍完整保存在 ``tool_result`` 里，事实板/探测器读的是它。
        """
        parts = [f"ok: {self.ok}"]
        if self.metadata:
            parts.append("metadata:\n" + str(self.metadata))
        if self.output:
            parts.append("output:\n" + self.output)
        if self.error:
            parts.append("error:\n" + self.error)
        full = "\n\n".join(parts)
        if len(full) <= max_chars:
            return full

        body = "\n\n".join(parts[1:])
        excerpt = _key_excerpt(body, limit=max(80, min(600, max_chars // 2)))
        prefix = f"ok: {self.ok}"
        if excerpt:
            prefix += "\n\n[关键行]\n" + excerpt
        note = f"\n...[观察结果已截断，原始长度 {len(full)} 字符]"
        budget = max(0, max_chars - len(prefix) - len(note) - 2)
        return prefix + "\n\n" + body[:budget] + note


class EmptyArgs(BaseModel):
    """无参数工具的占位 schema。"""


class CtfBaseTool(ABC):
    """CTF 工具抽象基类。"""

    name: str
    description: str
    args_schema: Type[BaseModel] = EmptyArgs

    @abstractmethod
    def run(self, **kwargs: Any) -> ToolResult:
        """执行工具并返回 ToolResult。"""
        raise NotImplementedError

    def as_langchain_tool(self) -> StructuredTool:
        """转换为 LangChain StructuredTool，便于后续扩展到工具调用模型。"""
        return StructuredTool.from_function(
            name=self.name,
            description=self.description,
            args_schema=self.args_schema,
            func=lambda **kwargs: self.run(**kwargs).model_dump(),
        )
