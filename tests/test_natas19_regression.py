"""natas19 十六进制会话爆破回归：PHPSESSID=hex(\"<id>-admin\")。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.natas import hex_session_brute_exec, session_brute_exec  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
PAGE = ('<p>This page uses ... session IDs are no longer sequential...</p>'
        '<form action="index.php" method="POST">Username: <input name="username">'
        '<input name="password"></form>')
SOURCE = ('<?php $maxid = 640; function createID($user){ $idnum=rand(1,$maxid); '
          'return bin2hex("$idnum-$user"); } '
          'function isValidID($id){ return (bool)preg_match(\'/^\\d+-\\w+$/\', myhex2bin($id)); } '
          'if(array_key_exists("PHPSESSID",$_COOKIE)){ session_start(); } ?>')
DESC19 = ("这是一个授权 CTF Web 题，已知用户是natas19，password为"
          "qvwtMqAcVSBlf7HE3sw9pljhqqPF9MMT，请尝试找到下一关的 口令")


class TestNatas19HexSession(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas19", "qvwtMqAcVSBlf7HE3sw9pljhqqPF9MMT")
        self.addCleanup(clear_basic_auth)

    def _state(self, text=PAGE + SOURCE):
        return {"challenge": {"description": DESC19,
                              "url": "http://natas19.natas.labs.overthewire.org/"},
                "history": [{"step": 1, "action": "http_request", "observation": "ok",
                             "tool_result": {"ok": True, "output": text,
                                             "metadata": {"status": 200}}}],
                "flag_candidates": []}

    def test_hex_brute_fires_for_natas19(self):
        decision = hex_session_brute_exec(self._state())
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        self.assertEqual(decision["action_input"]["timeout"], 300)
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_HEX_SESSION_BRUTE_EXEC", code)
        self.assertIn("MAXID = 640", code)
        self.assertIn("hexlify", code)
        self.assertIn("-admin", code)
        self.assertIn("PHPSESSID", code)

    def test_plain_session_brute_does_not_fire_for_natas19(self):
        # 数字会话爆破是 natas18 的解法，natas19 必须 hex 编码
        self.assertIsNone(session_brute_exec(self._state()))

    def test_playbook_leads_with_hex_session_brute(self):
        store = KnowledgeStore(KNOWLEDGE)
        pb = store.playbook(DESC19 + " " + PAGE + " " + SOURCE,
                            category="web-auth", level=19)
        self.assertEqual(pb["sources"][0], "web-natas19-hex-session-brute")
        joined = " ".join(pb["steps"][:4])
        self.assertIn("bin2hex", joined)
        self.assertIn("admin", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
