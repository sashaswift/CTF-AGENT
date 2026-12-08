"""natas27 回归：varchar(64) 用户名截断 + MySQL 忽略尾随空格，dumpData(trim) 泄露 natas28。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.natas import truncation_exec  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
SOURCE = ('<?php /* CREATE TABLE users( username varchar(64), password varchar(64) ); */ '
          'function createUser($u,$p){ $u=mysqli_real_escape_string($link,substr($u,0,64)); '
          'if($u!=trim($u)){echo "Go away";return;} mysqli_query($link,"INSERT INTO users(username,password) '
          'values(\\\'$u\\\',\\\'$p\\\')"); } function dumpData($u){ $u=trim($u); '
          '$r=mysqli_query($link,"SELECT * from users where username=\\\'$u\\\'"); '
          'return print_r(mysqli_fetch_assoc($r),true); } ?>')
PAGE = '<form action="index.php" method="POST"><input name="username"><input name="password"></form>'
DESC27 = ("这是一个授权 CTF Web 题，已知用户是natas27，password为"
          "mj2mBEPWycXTTg5BXYT7UPXgXHx5hjvV，请尝试找到下一关的口令")


class TestNatas27Truncation(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas27", "mj2mBEPWycXTTg5BXYT7UPXgXHx5hjvV")
        self.addCleanup(clear_basic_auth)

    def _state(self, text=PAGE + SOURCE):
        return {"challenge": {"description": DESC27,
                              "url": "http://natas27.natas.labs.overthewire.org/"},
                "history": [{"step": 1, "action": "http_request", "observation": "ok",
                             "tool_result": {"ok": True, "output": text,
                                             "metadata": {"status": 200}}}],
                "flag_candidates": []}

    def test_truncation_fires_for_natas27(self):
        decision = truncation_exec(self._state())
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        self.assertEqual(decision["action_input"]["timeout"], 300)
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_TRUNCATION_EXEC", code)
        self.assertIn("natas28", code)
        self.assertIn('" " * 57', code)

    def test_not_fired_for_natas26(self):
        state = self._state()
        state["challenge"]["description"] = "已知用户是natas26，password为x"
        state["challenge"]["url"] = "http://natas26.natas.labs.overthewire.org/"
        self.assertIsNone(truncation_exec(state))

    def test_playbook_mentions_truncation(self):
        import json
        entry = json.loads((KNOWLEDGE / "curated" /
                            "web-natas27-username-truncation.json").read_text(encoding="utf-8"))
        joined = " ".join(entry["playbook"])
        self.assertIn("varchar(64)", joined)
        self.assertIn("57 空格", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
