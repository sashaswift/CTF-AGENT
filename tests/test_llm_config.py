"""LLM 配置（思考模式 / extra_body）的测试。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from types import SimpleNamespace  # noqa: E402

from utils.llm import resolve_extra_body  # noqa: E402


def _cfg(model, thinking=False, extra_body=None):
    return SimpleNamespace(model=model, thinking=thinking, extra_body=extra_body)


class TestResolveExtraBody(unittest.TestCase):
    def test_qwen_thinking(self):
        cfg = _cfg("Qwen/Qwen3-14B", thinking=True)
        self.assertEqual(resolve_extra_body(cfg),
                         {"chat_template_kwargs": {"enable_thinking": True}})

    def test_generic_thinking(self):
        cfg = _cfg("some-model", thinking=True)
        self.assertEqual(resolve_extra_body(cfg), {"thinking": True})

    def test_no_thinking(self):
        self.assertEqual(resolve_extra_body(_cfg("Qwen/Qwen3-14B")), {})

    def test_user_extra_body_wins(self):
        cfg = _cfg("Qwen/Qwen3-14B", thinking=True,
                   extra_body={"chat_template_kwargs": {"enable_thinking": False}})
        # 用户显式给的字段优先，不再被 thinking 覆盖
        self.assertEqual(resolve_extra_body(cfg),
                         {"chat_template_kwargs": {"enable_thinking": False}})

    def test_extra_body_merge(self):
        cfg = _cfg("Qwen/Qwen3-14B", thinking=True, extra_body={"top_p": 0.9})
        result = resolve_extra_body(cfg)
        self.assertEqual(result["top_p"], 0.9)
        self.assertEqual(result["chat_template_kwargs"], {"enable_thinking": True})


if __name__ == "__main__":
    unittest.main(verbosity=2)
