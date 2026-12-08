"""技能自带分析器（detectors.py）的测试。

这部分专门验证"题型语义归技能"：SQL 注入的可用引号推断应该在
``skills/ctf-web/sql-injection/detectors.py`` 里，而不是写死在通用事实板。
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.facts import build_facts, render_facts  # noqa: E402
from utils.skill_ext import available_detectors, run_detectors  # noqa: E402


def http_item(step, body, sha, size):
    return {
        "step": step,
        "action": "http_request",
        "action_input": {"url": "http://t/", "method": "POST", "body": body},
        "observation": "ok",
        "tool_result": {"ok": True, "output": "", "metadata": {
            "status": 200, "body_sha256": sha, "body_bytes_read": size}},
    }


HISTORY = [
    http_item(3, "username=admin&password=x", "base", 1829),
    http_item(7, "username=admin%27%20ununionion%20seselectlect%201,2,3%23", "base", 1829),
    http_item(47, "username=admin%22%20and%201=2%20ununionion%20seselectlect%201,2,3%23", "good", 313),
]


class TestSkillDetectors(unittest.TestCase):
    def test_sql_skill_ships_detector(self):
        self.assertIn("sql-injection", available_detectors())

    def test_detects_double_quote_context(self):
        facts = build_facts(HISTORY, challenge={"url": "http://t/"}, max_steps=40)
        notes = run_detectors(HISTORY, facts, ["sql-injection"])
        self.assertTrue(notes["notes"])
        self.assertIn("双引号", notes["notes"][0])
        self.assertEqual(notes["data"]["quote"], '"')

    def test_no_note_when_every_response_is_baseline(self):
        history = HISTORY[:2]
        facts = build_facts(history, challenge={"url": "http://t/"}, max_steps=40)
        notes = run_detectors(history, facts, ["sql-injection"])
        self.assertEqual(notes["notes"], [])

    def test_unknown_skill_is_ignored(self):
        facts = build_facts(HISTORY, challenge={"url": "http://t/"}, max_steps=40)
        self.assertEqual(run_detectors(HISTORY, facts, ["not-a-skill"])["notes"], [])

    def test_skill_without_detector_is_ignored(self):
        facts = build_facts(HISTORY, challenge={"url": "http://t/"}, max_steps=40)
        self.assertEqual(run_detectors(HISTORY, facts, ["xss"])["notes"], [])

    def test_notes_flow_into_rendered_facts(self):
        facts = build_facts(HISTORY, challenge={"url": "http://t/"}, max_steps=40)
        facts["skill_notes"] = run_detectors(HISTORY, facts, ["sql-injection"])
        rendered = render_facts(facts)
        self.assertIn("注入上下文", rendered)
        self.assertIn("双引号", rendered)
        # 事实板本身不应该出现题型专属字段
        self.assertNotIn("sink_context", json.dumps(facts, ensure_ascii=False))


if __name__ == "__main__":
    unittest.main(verbosity=2)
