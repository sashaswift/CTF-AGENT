"""P0 改造的离线单元测试（不需要靶场、不需要 LLM）。

运行：
    python -m unittest discover -s tests -v
或：
    python tests/test_p0.py
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pydantic import BaseModel, ConfigDict  # noqa: E402

from agent.prompts import build_react_prompt  # noqa: E402
from agent.react_agent import CtfReactAgent  # noqa: E402
from ctf_tool.base import CtfBaseTool, ToolResult  # noqa: E402
from ctf_tool.bypass_tools import (  # noqa: E402
    BypassLabTool,
    apply_filter,
    solve_payloads,
    sql_equivalent,
)
from utils.config import AgentConfig  # noqa: E402
from utils.facts import build_facts, render_facts, response_signature  # noqa: E402

BLACKLIST = ["select", "union", "flag", "or", "ro", "where"]

WAF_SOURCE_OBSERVATION = (
    "ok: True\n\noutput:\n"
    '<code><span style="color: #000000">\n'
    '<span style="color: #0000BB">&lt;?php<br /></span>'
    '<span style="color: #007700">function&nbsp;</span>'
    '<span style="color: #0000BB">waf</span><span style="color: #007700">(</span>'
    '<span style="color: #0000BB">$var</span><span style="color: #007700">)<br />{<br />'
    '&nbsp;&nbsp;&nbsp;&nbsp;</span><span style="color: #0000BB">$blacklist&nbsp;</span>'
    '<span style="color: #007700">=&nbsp;array(</span>'
    '<span style="color: #DD0000">"select"</span><span style="color: #007700">,&nbsp;</span>'
    '<span style="color: #DD0000">"union"</span><span style="color: #007700">,&nbsp;</span>'
    '<span style="color: #DD0000">"flag"</span><span style="color: #007700">,&nbsp;</span>'
    '<span style="color: #DD0000">"or"</span><span style="color: #007700">,&nbsp;</span>'
    '<span style="color: #DD0000">"ro"</span><span style="color: #007700">,&nbsp;</span>'
    '<span style="color: #DD0000">"where"</span><span style="color: #007700">);<br />'
    '&nbsp;&nbsp;&nbsp;&nbsp;</span><span style="color: #0000BB">$var&nbsp;</span>'
    '<span style="color: #007700">=&nbsp;</span><span style="color: #0000BB">str_ireplace</span>'
    '<span style="color: #007700">(</span><span style="color: #0000BB">$blacklist</span>'
    '<span style="color: #007700">,</span><span style="color: #DD0000">""</span>'
    '<span style="color: #007700">,</span><span style="color: #0000BB">$var</span>'
    '<span style="color: #007700">);<br />&nbsp;&nbsp;&nbsp;&nbsp;return&nbsp;</span>'
    '<span style="color: #0000BB">$var</span><span style="color: #007700">;<br />}</span>\n'
    "</span>\n</code>"
)


def http_item(step: int, body: str, sha: str = "21c66460", status: int = 200,
              bytes_read: int = 1829) -> dict:
    return {
        "step": step,
        "action": "http_request",
        "action_input": {"url": "http://target/login", "method": "POST", "body": body},
        "observation": f"ok: True\n\noutput:\n<html>{sha}</html>",
        "tool_result": {
            "ok": True,
            "output": "<html>body</html>",
            "error": None,
            "metadata": {"status": status, "body_sha256": sha, "body_bytes_read": bytes_read},
        },
        "experiment": {"hypothesis": "h", "change": f"change-{step}"},
    }


class TestBypassLab(unittest.TestCase):
    def test_str_ireplace_semantics(self):
        # 单趟、非重叠、替换为空：'oorr' 删掉中间的 'or' 后重新拼成 'or'
        self.assertEqual(apply_filter("admin'oorr'1'='1'#", BLACKLIST), "admin'or'1'='1'#")
        # 只写一个 'oor' 只会剩 'o' —— 这正是原日志里失败的那种写法
        self.assertEqual(apply_filter("admin'oor'1'='1'#", BLACKLIST), "admin'o'1'='1'#")

    def test_solve_union_payload(self):
        target = "1' union select 1,2,3#"
        solved = solve_payloads(target, BLACKLIST)
        self.assertTrue(solved["candidates"], "应至少求出一个等价候选")
        for candidate in solved["candidates"]:
            self.assertTrue(
                sql_equivalent(apply_filter(candidate, BLACKLIST), target),
                f"候选经过滤后必须等价于 target: {candidate}",
            )
        self.assertIn("1' ununionion seselectlect 1,2,3#", solved["candidates"])

    def test_comment_split_variant(self):
        solved = solve_payloads("union select 1#", BLACKLIST, max_results=30)
        joined = " ".join(solved["candidates"])
        self.assertIn("/**/", joined)

    def test_tool_verify_mode(self):
        result = BypassLabTool().run(
            blacklist=BLACKLIST,
            payload="admin'oorr'1'='1'#",
            target="admin'or'1'='1'#",
        )
        self.assertTrue(result.ok)
        self.assertTrue(result.metadata["equivalent_to_target"])
        self.assertIn("admin'or'1'='1'#", result.output)

    def test_tool_requires_input(self):
        self.assertFalse(BypassLabTool().run(blacklist=BLACKLIST).ok)
        self.assertFalse(BypassLabTool().run(target="union select 1#").ok)


class TestFacts(unittest.TestCase):
    def test_filter_extraction_survives_long_history(self):
        history = [http_item(3, "username=admin&password=admin")]
        history[0]["observation"] = WAF_SOURCE_OBSERVATION
        history[0]["tool_result"] = None

        facts = build_facts(history, challenge={"url": "http://target/login"}, max_steps=30)
        self.assertEqual(len(facts["filters"]), 1)
        self.assertEqual(facts["filters"][0]["tokens"], BLACKLIST)
        self.assertIn("str_ireplace", facts["filters"][0]["semantics"])

        # 再跑 20 步无关请求：早期过滤器事实仍在（不随上下文窗口滚出）
        for step in range(4, 24):
            history.append(http_item(step, f"username=probe{step}&password=x"))
        facts = build_facts(history, challenge={"url": "http://target/login"}, max_steps=30)
        self.assertEqual(facts["filters"][0]["tokens"], BLACKLIST)
        self.assertEqual(facts["filters"][0]["step"], 3)

    def test_constant_streak_and_render(self):
        history = [http_item(step, f"username=probe{step}&password=x") for step in range(1, 6)]
        facts = build_facts(history, challenge={"url": "http://target/login"}, max_steps=30)
        self.assertEqual(facts["constant_streak"], 5)
        # 第 1 步是"新响应"，其后 4 步都没有产生新指纹
        self.assertEqual(facts["stale_steps"], 4)
        self.assertEqual(facts["steps_left"], 25)
        rendered = render_facts(facts)
        self.assertIn("停滞告警", rendered)
        # 步数快用完时应提示“优先收尾拿 flag”
        self.assertNotIn("收尾提醒", rendered)
        tight = render_facts(build_facts(history, challenge={"url": "http://target/login"}, max_steps=7))
        self.assertIn("收尾提醒", tight)
        self.assertIn("双写", render_facts(build_facts([{
            **http_item(1, "username=admin"),
            "observation": WAF_SOURCE_OBSERVATION,
            "tool_result": None,
        }], max_steps=30)))

    def test_response_signature_from_output(self):
        item = {"tool_result": {"ok": True, "output": "a b\nc", "metadata": {}}}
        self.assertEqual(response_signature(item), response_signature({"tool_result": {"ok": True, "output": "a b c"}}))
        self.assertIsNone(response_signature({"tool_result": {"ok": True, "output": "   "}}))

    def test_skill_notes_are_rendered_generically(self):
        """事实板只负责渲染技能给出的结论，不关心结论来自哪个题型。"""
        facts = build_facts([http_item(1, "username=a", "s")], challenge={"url": "http://t/"}, max_steps=40)
        facts["skill_notes"] = {"notes": ["[某技能] 可用闭合符：双引号"], "data": {}}
        self.assertIn("[某技能] 可用闭合符", render_facts(facts))


class FlexibleArgs(BaseModel):
    model_config = ConfigDict(extra="allow")
    url: str | None = None
    method: str | None = None
    body: str | None = None
    command: str | None = None
    name: str | None = None
    timeout: int | None = None
    target: str | None = None


class DummyTool(CtfBaseTool):
    args_schema = FlexibleArgs

    def __init__(self, name: str):
        self.name = name
        self.description = name

    def run(self, **kwargs):
        return ToolResult(ok=True, output="", metadata={})


def make_agent() -> CtfReactAgent:
    agent = object.__new__(CtfReactAgent)
    agent.config = SimpleNamespace(agent=AgentConfig())
    names = ["http_request", "run_command", "dirsearch_scan", "sqlmap_check", "bypass_lab", "read_skill"]
    agent.tools = {name: DummyTool(name) for name in names}
    return agent


class TestGuards(unittest.TestCase):
    def setUp(self):
        self.agent = make_agent()
        self.url = "http://target/login"

    def _decision(self, action="http_request", change="new-variable", payload="admin'oorr'1'='1'#"):
        return {
            "thought": "测试决策",
            "action": action,
            "action_input": {"url": self.url, "method": "POST", "body": f"username={payload}&password=x"},
            "experiment": {"hypothesis": "h", "evidence": [], "change": change, "expected": "e"},
        }

    def test_repeat_within_window_is_rejected(self):
        history = [http_item(1, "username=admin&password=x")]
        with self.assertRaises(ValueError) as ctx:
            self.agent._validate_decision(self._decision(payload="admin"), history, {"stale_steps": 1})
        self.assertIn("最近", str(ctx.exception))

    def test_different_variable_is_allowed(self):
        history = [http_item(1, "username=admin&password=x")]
        self.agent._validate_decision(self._decision(payload="admin'#"), history, {"stale_steps": 1})

    def test_repeat_ignores_timeout_field(self):
        history = [http_item(1, "username=admin&password=x")]
        decision = self._decision(payload="admin")
        decision["action_input"]["timeout"] = 30
        with self.assertRaises(ValueError):
            self.agent._validate_decision(decision, history, {"stale_steps": 1})

    def test_stagnation_blocks_scan_tools(self):
        history = [http_item(step, f"username=p{step}") for step in range(1, 5)]
        facts = {"stale_steps": 4}
        decision = {"thought": "再扫一次目录", "action": "dirsearch_scan",
                    "action_input": {"target": self.url}, "experiment": {"change": "新目录"}}
        with self.assertRaises(ValueError) as ctx:
            self.agent._validate_decision(decision, history, facts)
        self.assertIn("停滞", str(ctx.exception))

    def test_stagnation_requires_new_change(self):
        history = [http_item(step, f"username=p{step}") for step in range(1, 5)]
        facts = {"stale_steps": 4}
        with self.assertRaises(ValueError) as ctx:
            self.agent._validate_decision(self._decision(change="change-4"), history, facts)
        self.assertIn("change", str(ctx.exception))

    def test_stagnation_allows_new_hypothesis(self):
        history = [http_item(step, f"username=p{step}") for step in range(1, 5)]
        facts = {"stale_steps": 4}
        self.agent._validate_decision(self._decision(change="换用双写绕过"), history, facts)


class TestPrompt(unittest.TestCase):
    def test_prompt_contains_facts_and_new_rules(self):
        history = [http_item(1, "username=admin&password=x")]
        history[0]["observation"] = WAF_SOURCE_OBSERVATION
        history[0]["tool_result"] = None
        facts = build_facts(history, challenge={"url": "http://target/login"}, max_steps=30)
        prompt = build_react_prompt(
            challenge={"url": "http://target/login"},
            tools=[DummyTool("http_request")],
            history=history,
            flag_candidates=[],
            step=1,
            max_steps=30,
            facts=facts,
        )
        self.assertIn("已知事实", prompt)
        self.assertIn("select/union/flag/or/ro/where", prompt)
        self.assertIn("阳性对照", prompt)
        self.assertIn("想到即发", prompt)
        self.assertIn("bypass_lab", prompt)


if __name__ == "__main__":
    unittest.main(verbosity=2)
