"""natas24 回归：passwd[]=x 绕过 strcmp 返回 null。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.natas import strcmp_exec  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
PAGE = ('<form name="input" method="get"><input type="text" name="passwd"></form>')
SOURCE = ('<?php if(array_key_exists("passwd",$_REQUEST)){ '
          'if(!strcmp($_REQUEST["passwd"],"<censored>")){ echo "natas25 password"; } } ?>')
DESC24 = ("这是一个授权 CTF Web 题，已知用户是natas24，password为"
          "shlL4BvOtawNCd81dwdKRHFzmTEjYYQX，请尝试找到下一关的 口令")


class TestNatas24Strcmp(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas24", "shlL4BvOtawNCd81dwdKRHFzmTEjYYQX")
        self.addCleanup(clear_basic_auth)

    def _state(self, text=PAGE + SOURCE):
        return {"challenge": {"description": DESC24,
                              "url": "http://natas24.natas.labs.overthewire.org/"},
                "history": [{"step": 1, "action": "http_request", "observation": "ok",
                             "tool_result": {"ok": True, "output": text,
                                             "metadata": {"status": 200}}}],
                "flag_candidates": []}

    def test_strcmp_fires_for_natas24(self):
        decision = strcmp_exec(self._state())
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        self.assertEqual(decision["action_input"]["timeout"], 300)
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_STRCMP_EXEC", code)
        self.assertIn("passwd[]=x", code)

    def test_not_fired_for_natas23(self):
        state = self._state()
        state["challenge"]["description"] = "已知用户是natas23，password为x"
        state["challenge"]["url"] = "http://natas23.natas.labs.overthewire.org/"
        self.assertIsNone(strcmp_exec(state))

    def test_playbook_mentions_array_bypass(self):
        import json
        entry = json.loads((KNOWLEDGE / "curated" /
                            "web-natas24-strcmp-bypass.json").read_text(encoding="utf-8"))
        joined = " ".join(entry["playbook"])
        self.assertIn("passwd[]=x", joined)
        self.assertIn("strcmp", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
