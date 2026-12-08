"""natas17 时间盲注回归：exists 回显被注释，只能用 SLEEP。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.natas import blind_exec, time_blind_exec  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
PAGE = ('<form action="index.php" method="POST">Username: <input name="username">'
        '<input type="submit" value="Check existence" /></form>')
SOURCE = ('<?php $query="SELECT * from users where username=\\"".$_REQUEST["username"]."\\""; '
          '//echo "This user exists.<br>"; //echo "This user doesn\'t exist.<br>"; '
          'mysqli_query($link,$query); ?>')
DESC17 = ("这是一个授权 CTF Web 题，已知用户是natas17，password为"
          "KLdAM3VZux8o6TbkbhuaG5KtYjI77tfx，请尝试找到下一关的 口令")


class TestNatas17TimeBlind(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas17", "KLdAM3VZux8o6TbkbhuaG5KtYjI77tfx")
        self.addCleanup(clear_basic_auth)

    def _state(self):
        return {"challenge": {"description": DESC17,
                              "url": "http://natas17.natas.labs.overthewire.org/"},
                "history": [{"step": 1, "action": "http_request", "observation": "ok",
                             "tool_result": {"ok": True, "output": PAGE + SOURCE,
                                             "metadata": {"status": 200}}}],
                "flag_candidates": []}

    def test_time_blind_fires_for_natas17(self):
        decision = time_blind_exec(self._state())
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        self.assertEqual(decision["action_input"]["timeout"], 300)
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_TIME_BLIND_EXEC", code)
        self.assertIn("SLEEP(1)", code)
        self.assertIn("natas18", code)

    def test_exists_blind_does_not_fire_for_natas17(self):
        # natas17 的 exists echo 是注释，不能用 exists 二分
        self.assertIsNone(blind_exec(self._state()))

    def test_time_blind_not_fired_for_natas15(self):
        state = self._state()
        state["challenge"]["description"] = "已知用户是natas15，password为x"
        state["challenge"]["url"] = "http://natas15.natas.labs.overthewire.org/"
        self.assertIsNone(time_blind_exec(state))

    def test_playbook_leads_with_sleep_oracle(self):
        store = KnowledgeStore(KNOWLEDGE)
        pb = store.playbook(DESC17 + " " + PAGE + " " + SOURCE,
                            category="web-sql", level=17)
        self.assertEqual(pb["sources"][0], "web-natas17-time-blind-sql")
        joined = " ".join(pb["steps"][:4])
        self.assertIn("SLEEP(1)", joined)
        self.assertIn("ASCII(substr(password", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
