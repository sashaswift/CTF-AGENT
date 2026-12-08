"""用真实失败日志做回归验证（P0 事件板 / 守卫 / 提示词）。

数据来源：``tests/data/failing_sql_login.json``，由 ``checkpoints/run_20261118_092908.json``
裁剪而来（同一道 SQL 注入题的真实失败轨迹，20 步）。固定成 fixture 是为了不随
checkpoints/ 清理而丢失回归能力。
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pydantic import BaseModel, ConfigDict  # noqa: E402

from agent.prompts import build_react_prompt  # noqa: E402
from agent.react_agent import CtfReactAgent, PolicyRejection  # noqa: E402
from ctf_tool.base import CtfBaseTool, ToolResult  # noqa: E402
from utils.config import AgentConfig  # noqa: E402
from utils.facts import build_facts, render_facts  # noqa: E402

FIXTURE = ROOT / "tests" / "data" / "failing_sql_login.json"
EXPECTED_TOKENS = ["select", "union", "flag", "or", "ro", "where"]


class FlexibleArgs(BaseModel):
    model_config = ConfigDict(extra="allow")
    url: str | None = None
    method: str | None = None
    body: str | None = None
    command: str | None = None
    name: str | None = None
    timeout: int | None = None
    target: str | None = None
    blacklist: list | None = None


class DummyTool(CtfBaseTool):
    args_schema = FlexibleArgs

    def __init__(self, name: str):
        self.name = name
        self.description = name

    def run(self, **kwargs):
        return ToolResult(ok=True)


def make_agent() -> CtfReactAgent:
    agent = object.__new__(CtfReactAgent)
    agent.config = SimpleNamespace(agent=AgentConfig(knowledge_enabled=False))
    agent.tools = {name: DummyTool(name) for name in
                   ("http_request", "run_command", "dirsearch_scan", "sqlmap_check",
                    "bypass_lab", "read_skill", "run_python")}
    return agent


@unittest.skipUnless(FIXTURE.exists(), f"缺少回归数据: {FIXTURE}")
class TestReplayFailingRun(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.state = json.loads(FIXTURE.read_text(encoding="utf-8"))
        cls.history = cls.state["history"]
        cls.facts = build_facts(cls.history, challenge=cls.state["challenge"],
                                max_steps=cls.state["max_steps"])

    def test_filter_model_extracted_from_real_observation(self):
        self.assertTrue(self.facts["filters"])
        self.assertEqual(self.facts["filters"][0]["tokens"], EXPECTED_TOKENS)
        self.assertIn("str_ireplace", self.facts["filters"][0]["semantics"])

    def test_sink_detected(self):
        self.assertTrue(self.facts["sinks"])
        sink = self.facts["sinks"][0]
        self.assertEqual(sink["method"], "POST")
        self.assertIn("username", sink["params"])

    def test_stagnation_is_visible(self):
        self.assertGreaterEqual(self.facts["stale_steps"], 4)
        self.assertIn("停滞告警", render_facts(self.facts))

    def test_late_prompt_still_contains_early_source_evidence(self):
        prompt = build_react_prompt(
            challenge=self.state["challenge"],
            tools=[DummyTool("http_request")],
            history=self.history,
            flag_candidates=[],
            step=len(self.history) - 1,
            max_steps=self.state["max_steps"],
            facts=self.facts,
        )
        self.assertIn("select/union/flag/or/ro/where", prompt)
        self.assertIn("已知事实", prompt)
        self.assertIn("双写", prompt)

    def test_exhausted_lists_repeated_payloads(self):
        # 这道题里 7 个不同的 POST 全部返回同一摘要 ⇒ 全部进入"已穷尽"
        self.assertGreaterEqual(len(self.facts["exhausted"]), 2)
        attempted = " ".join(self.facts["attempted_payloads"])
        self.assertIn("admin", attempted)
        self.assertIn("已穷尽", render_facts(self.facts))

    def test_repeating_early_payload_is_rejected_beyond_window(self):
        """窗口外的"已试过且响应未变"的请求，应由"已穷尽"拦住，而不是靠 8 步窗口。"""
        agent = make_agent()
        # step 8 复用了 step 3 的失败页（已出现过的摘要），且已在最近 8 步之外
        early = self.history[7]
        self.assertGreater(len(self.history) - 1 - 7, 8)
        decision = {
            "thought": "再发一次早前试过的凭据组合",
            "action": early["action"],
            "action_input": early["action_input"],
            "experiment": {"hypothesis": "h", "evidence": [], "change": "重复", "expected": "e"},
        }
        with self.assertRaises(PolicyRejection):
            agent._validate_decision(decision, self.history, self.facts)

    def test_new_hypothesis_payload_is_allowed(self):
        agent = make_agent()
        decision = {
            "thought": "换一个未试过的列数组合",
            "action": "http_request",
            "action_input": {
                "url": self.state["challenge"]["url"],
                "method": "POST",
                "body": "username=1' ununionion seselectlect 1,2,3,4%23&password=x&submit=1",
            },
            "experiment": {"hypothesis": "四列 union", "evidence": [], "change": "列数改为 4", "expected": "e"},
        }
        agent._validate_decision(decision, self.history, self.facts)


if __name__ == "__main__":
    unittest.main(verbosity=2)
