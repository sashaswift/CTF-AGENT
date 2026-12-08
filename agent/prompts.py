"""ReAct 提示词模板。

本项目采用 JSON 形式的 ReAct 输出，避免解析自由文本时出现歧义。
"""

from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List

from ctf_tool.base import CtfBaseTool
from ctf_tool.skill_tools import skill_catalog
from utils.facts import render_facts
from utils.router import render_route


def _truncate(text: str, limit: int = 3000) -> str:
    """截断过长文本，避免提示词无限增长。"""
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n...[已截断，原始长度 {len(text)} 字符]"


def _compact_schema(schema: Dict[str, Any]) -> Dict[str, str]:
    """把冗长的 Pydantic JSON Schema 压成 `参数名: 类型`，省 token（小模型语境下可读性也更好）。"""
    props = schema.get("properties", {}) or {}
    required = set(schema.get("required", []) or [])
    out = {}
    for name, info in props.items():
        typ = info.get("type", "")
        if typ == "object":
            typ = "dict"
        elif typ == "array":
            typ = "list"
        out[name] = typ + ("*" if name in required else "")
    return out


def format_tools(tools: Iterable[CtfBaseTool]) -> str:
    """将工具列表格式化为 LLM 容易理解的 JSON（参数只留名字+类型，不倾倒完整 schema）。"""
    tool_items = []
    for tool in tools:
        try:
            schema = tool.args_schema.model_json_schema()
        except Exception:  # pragma: no cover - 兼容极端 Pydantic 场景
            schema = {}
        tool_items.append(
            {
                "name": tool.name,
                "description": _truncate(tool.description, 400),
                "args": _compact_schema(schema),
            }
        )
    return json.dumps(tool_items, ensure_ascii=False)


def format_history(history: List[Dict[str, Any]], limit: int = 6,
                   obs_limit: int = 700, thought_limit: int = 350) -> str:
    """将最近若干步历史格式化进上下文（步数、观察、思考都限长，省 TPM）。

    ``obs_limit`` 需容纳 ``ToolResult.to_observation`` 放在开头的 ``[关键行]`` 块
    （约 500 字符）：太小会把 Set-Cookie / 源码关键函数再次切掉。
    """
    if not history:
        return "暂无历史。"

    tail = history[-limit:]
    lines = []
    for item in tail:
        lines.append(
            json.dumps(
                {
                    "step": item.get("step"),
                    "thought": _truncate(str(item.get("thought", "")), thought_limit),
                    "action": item.get("action"),
                    "action_input": item.get("action_input", {}),
                    "observation": _truncate(str(item.get("observation", "")), obs_limit),
                },
                ensure_ascii=False,
            )
        )
    return "\n".join(lines)


def format_playbook(playbook: Dict[str, Any] | None) -> str:
    """把知识库起手式渲染成编号步骤。"""
    if not playbook:
        return ""
    steps = [str(step) for step in (playbook.get("steps") or []) if str(step).strip()]
    if not steps:
        return ""
    budget = playbook.get("budget") or 0
    header = "起手式（来自知识库的已验证流程，按顺序执行"
    if budget:
        header += f"，预计 {budget} 步内完成"
    header += "）："
    lines = [header]
    lines.extend(f"  {index}. {step}" for index, step in enumerate(steps, start=1))
    if playbook.get("skills"):
        lines.append(f"  相关技能：{', '.join(playbook['skills'])}")
    return "\n".join(lines)


def build_react_prompt(
    challenge: Dict[str, Any],
    tools: Iterable[CtfBaseTool],
    history: List[Dict[str, Any]],
    flag_candidates: List[str],
    step: int,
    max_steps: int,
    thought_max_chars: int = 500,
    facts: Dict[str, Any] | None = None,
    history_limit: int = 8,
    facts_max_chars: int = 1600,
    route: Dict[str, Any] | None = None,
    playbook: Dict[str, Any] | None = None,
    next_hint: str = "",
) -> str:
    """构建单轮思考提示词。"""
    challenge_text = json.dumps(challenge, ensure_ascii=False, indent=2)
    tools_text = format_tools(tools)
    history_text = format_history(history, limit=history_limit)
    flags_text = json.dumps(flag_candidates, ensure_ascii=False)
    facts_text = render_facts(facts, max_chars=facts_max_chars)
    route_text = render_route(route)
    playbook_text = format_playbook(playbook)
    skills_text = "需要时用 read_skill 读取具体技能（web / crypto / misc / reverse / pwn）；不要一次读取全部。"
    hint_block = ""
    if next_hint.strip():
        hint_block = f"\n## 建议下一步（优先执行，先做这个）\n{next_hint.strip()}\n"
    protocol_block = (
        "\n## 解题流程（每步照此思考，输出到 thought/experiment）\n"
        "1. 上一步观察揭示了什么？（入口 / 文件 / secret / Referer / Cookie / 表单 / 源码线索）\n"
        "2. 下一步的具体动作是什么？（一个真实的 http_request / run_command）\n"
        "3. 预期得到什么？（若与观察不符，说明偏离原因）\n"
        "重复同一动作 ≥4 次或观察多步无变化 = 死路，必须回到上一步观察按其提示换下一步。\n"
    )

    # 对小模型：把“当前该做什么”放最前，规则精简到模型真正能跟上的条目，其余固定内容靠后。
    return f"""
你是用于授权 CTF 靶场的自动化解题 Agent。每轮只输出一个**严格 JSON**：不要 Markdown、不要解释、不要在 JSON 后写文字。
{hint_block}
{protocol_block}
## 当前状态
题型路由：
{route_text}

{playbook_text}

已知事实（程序已从历史自动提取，可直接引用，不必重复验证）：
{facts_text}

## 最近历史
{history_text}

## 可用工具
{tools_text}

## 规则（必须遵守，精简版）
1. 每轮只做一个 action，拿到 observation 再继续下一轮；输出严格 JSON。
2. 只对授权目标操作；不执行破坏系统或越权扩散的命令。
3. 一次实验只改一个变量；结论引用实际观察，空正文不能证明包含成功。
4. **阳性对照**：不得仅凭"多次响应相同"断言无注入；下结论前必须有一次必然改变响应的对照（随机404、明显语法错误、超长或空参数）。否则只能记为"未观察到差异"。
5. **想到即发**：若 thought 已写出具体手法，下一个 action 必须是该手法的真实请求，不要只讨论。
6. 先 read_skill 加载相关技能（不要全读）；已知过滤器（黑名单/替换语义）时先用 bypass_lab 求"过滤后仍等价"的 payload 再按原请求发送：str_ireplace 单趟替换为空用双写（oorr→or、ununionion→union、seselectlect→select），且只对真正含黑名单词的标识符双写。
7. sqlmap/dirsearch/nmap 的否定结果只对"未被中间层改写的请求"有效；存在 WAF/过滤器时其 false negative 不算证据，要手工构造 payload 验证。
8. 反馈只有 1 bit（登录题失败页恒定、仅成功出现 flag）时不要微调 payload：改为枚举查询形状假设（引号上下文 / 校验在 SQL 还是 PHP(如 $row['password']==md5($p)) / 列数），一次验证一个完整假设。`or 1=1#` 失败通常说明校验不在 SQL，改用 union 伪造整行。
9. 一旦能通过 union/回显读数据，本轮目标就是**取完数据**（表→列→数据，直接拿 flag），不要回头重复验证注入；union 返回空字段=该表空或无匹配行（同一入口 500 才是 SQL 错误），换表/换列。
10. 起手式来自知识库已验证流程，按顺序执行；每一步要么推进下一步、要么明确否证；与当前观察冲突时先一句话说明再偏离。

## 题目信息
{challenge_text}

## 已发现的 Flag 候选
{flags_text}

## 输出格式（严格二选一）
调用工具：
{{
  "thought": "一句话说明下一步与证据",
  "action": "工具名称",
  "action_input": {{"参数名": "参数值"}},
  "experiment": {{"hypothesis": "待验证假设", "evidence": [], "change": "本轮变量", "expected": "预期差异"}},
  "final_answer": null
}}

结束解题：
{{
  "thought": "一句话说明为什么结束",
  "action": "final_answer",
  "action_input": {{}},
  "final_answer": "最终 flag 或解题结论"
}}
""".strip()
