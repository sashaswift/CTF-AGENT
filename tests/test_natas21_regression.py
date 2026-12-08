"""natas21 共站会话注入回归：主站与 experimenter 共享 session，写 admin=1。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.natas import colocated_session_exec  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
PAGE = ('<p>Note: this website is colocated with '
        '<a href="http://natas21-experimenter.natas.labs.overthewire.org">'
        'http://natas21-experimenter.natas.labs.overthewire.org</a></p>'
        '<p>You are logged in as a regular user...</p>')
SOURCE = ('<?php session_start(); '
          'if($_SESSION and array_key_exists("admin",$_SESSION) && $_SESSION["admin"]==1){ '
          'print_credentials(); } ?>')
DESC21 = ("这是一个授权 CTF Web 题，已知用户是natas21，password为"
          "7meHZ1l2zPoK2v1qfTUxq4Ydfja4UlmU，请尝试找到下一关的 口令")


class TestNatas21Colocated(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas21", "7meHZ1l2zPoK2v1qfTUxq4Ydfja4UlmU")
        self.addCleanup(clear_basic_auth)

    def _state(self, text=PAGE + SOURCE):
        return {"challenge": {"description": DESC21,
                              "url": "http://natas21.natas.labs.overthewire.org/"},
                "history": [{"step": 1, "action": "http_request", "observation": "ok",
                             "tool_result": {"ok": True, "output": text,
                                             "metadata": {"status": 200}}}],
                "flag_candidates": []}

    def test_colocated_fires_for_natas21(self):
        decision = colocated_session_exec(self._state())
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        self.assertEqual(decision["action_input"]["timeout"], 300)
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_COLOCATED_SESSION_EXEC", code)
        self.assertIn("natas21-experimenter", code)
        self.assertIn("admin", code)

    def test_not_fired_for_natas20(self):
        state = self._state()
        state["challenge"]["description"] = "已知用户是natas20，password为x"
        state["challenge"]["url"] = "http://natas20.natas.labs.overthewire.org/"
        self.assertIsNone(colocated_session_exec(state))

    def test_playbook_leads_with_colocated(self):
        store = KnowledgeStore(KNOWLEDGE)
        pb = store.playbook(DESC21 + " " + PAGE + " " + SOURCE,
                            category="web-auth", level=21)
        self.assertEqual(pb["sources"][0], "web-natas21-colocated-session")
        joined = " ".join(pb["steps"][:4])
        self.assertIn("experimenter", joined)
        self.assertIn("admin=1", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
