"""natas23 回归：passwd=11iloveyou 绕过 strstr(iloveyou) && >10。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.natas import passwd_iloveyou_exec  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
PAGE = ('<form name="input" method="get"><input type="text" name="passwd"></form>')
SOURCE = ('<?php if(array_key_exists("passwd",$_REQUEST)){ '
          'if(strstr($_REQUEST["passwd"],"iloveyou") && ($_REQUEST["passwd"] > 10)){ '
          'echo "natas24 password"; }} ?>')
DESC23 = ("这是一个授权 CTF Web 题，已知用户是natas23，password为"
          "CH1OBxJy8uAxMM15Nx6VXSMwcJbBbnS5，请尝试找到下一关的 口令")


class TestNatas23Iloveyou(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas23", "CH1OBxJy8uAxMM15Nx6VXSMwcJbBbnS5")
        self.addCleanup(clear_basic_auth)

    def _state(self, text=PAGE + SOURCE):
        return {"challenge": {"description": DESC23,
                              "url": "http://natas23.natas.labs.overthewire.org/"},
                "history": [{"step": 1, "action": "http_request", "observation": "ok",
                             "tool_result": {"ok": True, "output": text,
                                             "metadata": {"status": 200}}}],
                "flag_candidates": []}

    def test_iloveyou_fires_for_natas23(self):
        decision = passwd_iloveyou_exec(self._state())
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        self.assertEqual(decision["action_input"]["timeout"], 300)
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_PASSWD_ILOVEYOU_EXEC", code)
        self.assertIn("11iloveyou", code)

    def test_not_fired_for_natas22(self):
        state = self._state()
        state["challenge"]["description"] = "已知用户是natas22，password为x"
        state["challenge"]["url"] = "http://natas22.natas.labs.overthewire.org/"
        self.assertIsNone(passwd_iloveyou_exec(state))

    def test_playbook_mentions_11iloveyou(self):
        store = KnowledgeStore(KNOWLEDGE)
        pb = store.playbook(DESC23 + " " + PAGE + " " + SOURCE,
                            category="web-sql", level=23)
        import json
        entry = json.loads((KNOWLEDGE / "curated" /
                            "web-natas23-iloveyou-passwd.json").read_text(encoding="utf-8"))
        joined = " ".join(entry["playbook"])
        self.assertIn("11iloveyou", joined)
        self.assertIn("strstr", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
