"""Agent 状态定义。

这里尽量保持状态为 JSON 可序列化对象，方便随时写入 checkpoints/ 并在中断后恢复。
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, TypedDict


class HistoryItem(TypedDict, total=False):
    """单步 ReAct 历史记录。"""

    step: int
    thought: str
    action: str
    action_input: Dict[str, Any]
    observation: Optional[str]
    raw_response: str
    experiment: Dict[str, Any]
    response_metadata: Dict[str, Any]
    tool_result: Dict[str, Any]


class AgentState(TypedDict, total=False):
    """LangGraph 在各节点之间传递的状态。"""

    challenge: Dict[str, Any]
    history: List[HistoryItem]
    step: int
    max_steps: int
    finished: bool
    final_answer: Optional[str]
    flag_candidates: List[str]
    checkpoint_file: str
    error: Optional[str]
    decision_attempts: List[Dict[str, Any]]
    knowledge_records: List[Dict[str, Any]]
    loaded_skills: Dict[str, str]
    facts: Dict[str, Any]
    # 跨运行历史（上一次/前几次同靶场运行的尝试），必须在 State 里声明，
    # 否则 LangGraph 不会把它当作 channel 传递，checkpoint 里也存不下来。
    prior: Dict[str, Any]
    # 题型路由与知识库起手式（每步由代码重算）
    route: Dict[str, Any]
    playbook: Dict[str, Any]
