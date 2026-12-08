"""工具注册表。"""

from __future__ import annotations

from typing import Dict

from ctf_tool.base import CtfBaseTool
from ctf_tool.bypass_tools import BypassLabTool
from ctf_tool.command_tools import ContainerCommandTool, PythonExecutionTool
from ctf_tool.ctf_tools import (
    BinwalkTool,
    DirsearchTool,
    FileTypeTool,
    NmapTool,
    SqlmapTool,
    StegoTool,
    StringsTool,
)
from ctf_tool.submit_tool import FlagSubmitTool
from ctf_tool.skill_tools import ReadSkillTool
from ctf_tool.http_tools import HttpRequestTool
from ctf_tool.knowledge_tools import SearchKnowledgeTool, RecordKnowledgeTool
from utils.knowledge import KnowledgeStore
from utils.executor import BaseExecutor


def build_default_tools(config, executor: BaseExecutor) -> Dict[str, CtfBaseTool]:
    """构建默认工具集合。"""
    tools = [
        ReadSkillTool(),
        HttpRequestTool(executor),
        BypassLabTool(),
        ContainerCommandTool(executor),
        PythonExecutionTool(executor),
        NmapTool(executor),
        DirsearchTool(executor),
        SqlmapTool(executor),
        FileTypeTool(executor),
        BinwalkTool(executor),
        StringsTool(executor),
        StegoTool(executor),
        FlagSubmitTool(config.ctfd),
    ]
    if getattr(config.agent, "knowledge_enabled", True):
        store = KnowledgeStore(getattr(config.agent, "knowledge_dir", "knowledge"))
        tools.extend([SearchKnowledgeTool(store), RecordKnowledgeTool(store)])
    return {tool.name: tool for tool in tools}
