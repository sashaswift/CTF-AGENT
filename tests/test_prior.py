"""跨运行历史（resume / 同靶场重跑）与 resume 续跑语义的测试。"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pydantic import BaseModel, ConfigDict  # noqa: E402

from agent.react_agent import CtfReactAgent, PolicyRejection  # noqa: E402
from ctf_tool.base import CtfBaseTool, ToolResult  # noqa: E402
from utils.config import AgentConfig  # noqa: E402
from utils.facts import build_facts, render_facts  # noqa: E402
from utils.prior import load_prior_attempts  # noqa: E402

URL = "http://target:8080/"
OTHER_URL = "http://other:9090/"


def http_item(step, body, sha, status=200, size=1829):
    return {
        "step": step,
        "action": "http_request",
        "action_input": {"url": URL, "method": "POST", "body": body},
        "observation": "ok",
        "tool_result": {"ok": True, "output": "", "metadata": {
            "status": status, "body_sha256": sha, "body_bytes_read": size}},
        "experiment": {"change": f"step-{step}"},
    }


def write_checkpoint(directory: Path, name: str, url: str, history: list, finished: bool = True) -> Path:
    path = directory / name
    path.write_text(json.dumps({
        "challenge": {"url": url, "description": "x", "file": None, "notes": ""},
        "history": history,
        "step": len(history),
        "max_steps": 30,
        "finished": finished,
        "final_answer": "达到最大步数限制，自动停止。" if finished else None,
        "error": None,
        "flag_candidates": [],
        "checkpoint_file": str(path),
        "decision_attempts": [],
    }, ensure_ascii=False), encoding="utf-8")
    return path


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

    def __init__(self, name):
        self.name = name
        self.description = name

    def run(self, **kwargs):
        return ToolResult(ok=True)


def make_agent(checkpoint_dir: str = "checkpoints") -> CtfReactAgent:
    agent = object.__new__(CtfReactAgent)
    agent.config = SimpleNamespace(agent=AgentConfig(
        checkpoint_dir=checkpoint_dir, knowledge_enabled=False))
    agent.tools = {name: DummyTool(name) for name in
                   ("http_request", "run_command", "dirsearch_scan", "bypass_lab", "read_skill")}
    return agent


class TestPriorRuns(unittest.TestCase):
    def test_only_same_challenge_and_not_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_checkpoint(root, "run_a.json", URL, [
                http_item(1, "username=admin&password=wrong", "same-sha"),
                http_item(2, "username=admin'&password=wrong", "same-sha"),
            ])
            current = write_checkpoint(root, "run_b.json", URL, [
                http_item(1, "username=current", "cur"),
            ])
            write_checkpoint(root, "run_c.json", OTHER_URL, [
                http_item(1, "username=other", "other-sha"),
            ])

            prior = load_prior_attempts(root, challenge_url=URL, exclude=current, limit_runs=3)
            self.assertEqual(len(prior["runs"]), 1, prior["runs"])
            self.assertEqual(prior["count"], 2)
            bodies = " ".join(attempt["input"] for attempt in prior["attempts"])
            self.assertIn("admin", bodies)
            self.assertNotIn("other", bodies)
            self.assertNotIn("current", bodies)

    def test_limit_runs_zero_disables(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_checkpoint(root, "run_a.json", URL, [http_item(1, "a=b", "s")])
            prior = load_prior_attempts(root, challenge_url=URL, limit_runs=0)
            self.assertEqual(prior["count"], 0)
            self.assertEqual(prior["runs"], [])

    def test_prior_attempts_become_exhausted_when_response_repeats(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_checkpoint(root, "run_a.json", URL, [
                http_item(1, "username=admin&password=wrong", "same-sha"),
                http_item(2, "username=admin'&password=wrong", "same-sha"),
            ])
            prior = load_prior_attempts(root, challenge_url=URL)

            facts = build_facts([], challenge={"url": URL}, max_steps=30, prior=prior)
            # 同一摘要在历史里出现两次 ⇒ 这两条都判为已穷尽
            self.assertEqual(len(facts["exhausted"]), 2)
            self.assertEqual(facts["prior"]["count"], 2)
            rendered = render_facts(facts)
            self.assertIn("跨运行历史", rendered)
            self.assertIn("已穷尽", rendered)

    def test_single_occurrence_is_not_exhausted(self):
        """只出现过一次的响应（例如首页基线）不该被误判为穷尽。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_checkpoint(root, "run_a.json", URL, [
                http_item(1, "username=once", "only-once-sha"),
            ])
            prior = load_prior_attempts(root, challenge_url=URL)
            facts = build_facts([], challenge={"url": URL}, max_steps=30, prior=prior)
            self.assertEqual(facts["exhausted"], [])

    def test_guard_blocks_prior_attempt(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_checkpoint(root, "run_a.json", URL, [
                http_item(1, "username=admin&password=wrong", "same-sha"),
                http_item(2, "username=admin'&password=wrong", "same-sha"),
            ])
            prior = load_prior_attempts(root, challenge_url=URL)
            facts = build_facts([], challenge={"url": URL}, max_steps=30, prior=prior)
            agent = make_agent(str(root))

            blocked = {
                "thought": "重复上次运行的第一步",
                "action": "http_request",
                "action_input": {"url": URL, "method": "POST", "body": "username=admin&password=wrong"},
                "experiment": {"change": "重复历史", "hypothesis": "h", "evidence": [], "expected": "e"},
            }
            with self.assertRaises(PolicyRejection) as ctx:
                agent._validate_decision(blocked, [], facts)
            self.assertIn("此前", str(ctx.exception))

            allowed = dict(blocked)
            allowed["action_input"] = {"url": URL, "method": "POST",
                                       "body": "username=1' ununionion seselectlect 1,2,3%23"}
            allowed["experiment"] = {"change": "尝试 union 三列", "hypothesis": "h",
                                     "evidence": [], "expected": "e"}
            agent._validate_decision(allowed, [], facts)


class TestPriorIsAStateChannel(unittest.TestCase):
    """回归：``prior`` 必须在 AgentState 里声明，否则 LangGraph 会丢弃它。"""

    def test_prior_declared_in_state(self):
        from agent.state import AgentState
        self.assertIn("prior", AgentState.__annotations__)

    def test_run_persists_prior_into_facts(self):
        from agent.state import AgentState  # noqa: F401  确保导入不报错

        class FakeMessage:
            def __init__(self, content):
                self.content = content
                self.response_metadata = {"finish_reason": "stop"}
                self.usage_metadata = None

        class FakeLlm:
            def __init__(self):
                self.decisions = [
                    {"thought": "取基线", "action": "http_request",
                     "action_input": {"url": URL, "method": "GET"},
                     "experiment": {"change": "首次请求", "hypothesis": "h", "evidence": [], "expected": "e"}},
                    {"thought": "结束", "action": "final_answer", "action_input": {},
                     "final_answer": "n/a"},
                ]

            def invoke(self, messages):
                return FakeMessage(json.dumps(self.decisions.pop(0), ensure_ascii=False))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_checkpoint(root, "run_prev.json", URL, [
                http_item(1, "username=admin&password=wrong", "same-sha"),
                http_item(2, "username=admin'&password=wrong", "same-sha"),
            ])

            agent = object.__new__(CtfReactAgent)
            agent.config = SimpleNamespace(agent=AgentConfig(
                checkpoint_dir=str(root), knowledge_enabled=False, max_steps=2))
            agent.tools = {name: DummyTool(name) for name in
                           ("http_request", "run_command", "dirsearch_scan", "bypass_lab", "read_skill")}
            agent.llm = FakeLlm()
            agent.graph = agent._build_graph()

            state = agent.run(challenge={"url": URL, "description": "x", "file": None, "notes": ""},
                              max_steps=2)

            self.assertIn("prior", state, "prior 未作为 State channel 传递")
            self.assertGreaterEqual(state["prior"]["count"], 1)
            self.assertGreaterEqual(state["facts"]["prior"]["count"], 1, "facts 里应带回跨运行历史")


class TestResume(unittest.TestCase):
    @staticmethod
    def _write_manual(directory: Path, finished: bool, step: int, budget: int) -> Path:
        path = directory / "run_x.json"
        path.write_text(json.dumps({
            "challenge": {"url": URL},
            "history": [http_item(1, "username=admin&password=x", "sha1")],
            "step": step,
            "max_steps": budget,
            "finished": finished,
            "final_answer": "旧的结束语" if finished else None,
            "error": "旧错误" if finished else None,
            "flag_candidates": [],
            "checkpoint_file": str(path),
            "decision_attempts": [],
        }, ensure_ascii=False), encoding="utf-8")
        return path

    def test_finished_checkpoint_continues_with_extended_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            agent = make_agent(str(root))
            path = self._write_manual(root, finished=True, step=40, budget=40)

            state = agent._load_resume_state(str(path))
            self.assertFalse(state["finished"], "已结束的存档恢复后应继续跑")
            self.assertIsNone(state["error"])
            self.assertIsNone(state["final_answer"])
            self.assertEqual(state["max_steps"], 40 + AgentConfig().resume_extension)
            # 续跑写新存档，旧日志保留（它会作为跨运行历史被加载）
            self.assertNotEqual(state["checkpoint_file"], str(path))
            self.assertEqual(state["resumed_from"], str(path))
            self.assertTrue(path.exists())

    def test_explicit_max_steps_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            agent = make_agent(str(root))
            path = self._write_manual(root, finished=True, step=40, budget=40)

            state = agent._load_resume_state(str(path), max_steps=60)
            self.assertEqual(state["max_steps"], 60)
            self.assertFalse(state["finished"])

    def test_unfinished_checkpoint_keeps_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            agent = make_agent(str(root))
            path = self._write_manual(root, finished=False, step=5, budget=30)

            state = agent._load_resume_state(str(path))
            self.assertEqual(state["max_steps"], 30)
            self.assertFalse(state["finished"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
