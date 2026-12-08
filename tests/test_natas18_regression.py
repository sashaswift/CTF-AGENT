"""natas18 会话爆破回归：maxid 可枚举，遍历 PHPSESSID 找 admin。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.natas import session_brute_exec  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
PAGE = ('<p>Please login with your admin account...</p>'
        '<form action="index.php" method="POST">Username: <input name="username">'
        '<input name="password"></form>')
SOURCE = ('<?php $maxid = 640; function createID($user){ return rand(1,$maxid); } '
          'if(array_key_exists("PHPSESSID", $_COOKIE)) { session_start(); } ?>')
DESC18 = ("这是一个授权 CTF Web 题，已知用户是natas18，password为"
          "fDGn2A6Gsc0BUp3bZw0RNXpg0PZt40op，请尝试找到下一关的 口令")


class TestNatas18SessionBrute(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas18", "fDGn2A6Gsc0BUp3bZw0RNXpg0PZt40op")
        self.addCleanup(clear_basic_auth)

    def _state(self, text=PAGE + SOURCE):
        return {"challenge": {"description": DESC18,
                              "url": "http://natas18.natas.labs.overthewire.org/"},
                "history": [{"step": 1, "action": "http_request", "observation": "ok",
                             "tool_result": {"ok": True, "output": text,
                                             "metadata": {"status": 200}}}],
                "flag_candidates": []}

    def test_fires_with_parsed_maxid(self):
        decision = session_brute_exec(self._state())
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        self.assertEqual(decision["action_input"]["timeout"], 300)
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_SESSION_BRUTE_EXEC", code)
        self.assertIn("MAXID = 640", code)
        self.assertIn("PHPSESSID", code)

    def test_not_fired_for_natas17(self):
        state = self._state()
        state["challenge"]["description"] = "已知用户是natas17，password为x"
        state["challenge"]["url"] = "http://natas17.natas.labs.overthewire.org/"
        self.assertIsNone(session_brute_exec(state))

    def test_playbook_leads_with_session_brute(self):
        store = KnowledgeStore(KNOWLEDGE)
        pb = store.playbook(DESC18 + " " + PAGE + " " + SOURCE,
                            category="web-auth", level=18)
        self.assertEqual(pb["sources"][0], "web-natas18-session-brute")
        joined = " ".join(pb["steps"][:4])
        self.assertIn("PHPSESSID", joined)
        self.assertIn("640", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
