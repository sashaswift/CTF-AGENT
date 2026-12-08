"""natas20 会话投毒回归：session 文件按换行/空格切分，注入 name=foo\\nadmin 1。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.natas import session_poison_exec  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
PAGE = ('<form action="index.php" method="POST">Your name: <input name="name" value="">'
        '<input type="submit" value="Change name" /></form>')
SOURCE = ('<?php function myread($sid){ $data=file_get_contents(session_save_path()'
          '."/mysess_".$sid); foreach(explode("\\n",$data) as $line){ $p=explode(" ",$line,2); '
          'if($p[0]!="") $_SESSION[$p[0]]=$p[1]; } } '
          'if(array_key_exists("name",$_REQUEST)){ $_SESSION["name"]=$_REQUEST["name"]; } '
          'if(array_key_exists("admin",$_SESSION) && $_SESSION["admin"]==1){ print_credentials(); } ?>')
DESC20 = ("这是一个授权 CTF Web 题，已知用户是natas20，password为"
          "slOKYGsjlJhaqKliGvrgWAzln0JyrWao，请尝试找到下一关的 口令")


class TestNatas20SessionPoison(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas20", "slOKYGsjlJhaqKliGvrgWAzln0JyrWao")
        self.addCleanup(clear_basic_auth)

    def _state(self, text=PAGE + SOURCE):
        return {"challenge": {"description": DESC20,
                              "url": "http://natas20.natas.labs.overthewire.org/"},
                "history": [{"step": 1, "action": "http_request", "observation": "ok",
                             "tool_result": {"ok": True, "output": text,
                                             "metadata": {"status": 200}}}],
                "flag_candidates": []}

    def test_poison_fires_for_natas20(self):
        decision = session_poison_exec(self._state())
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        self.assertEqual(decision["action_input"]["timeout"], 300)
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_SESSION_POISON_EXEC", code)
        self.assertIn("admin 1", code)
        self.assertIn("foo", code)

    def test_not_fired_for_natas19(self):
        state = self._state()
        state["challenge"]["description"] = "已知用户是natas19，password为x"
        state["challenge"]["url"] = "http://natas19.natas.labs.overthewire.org/"
        self.assertIsNone(session_poison_exec(state))

    def test_playbook_leads_with_poison(self):
        store = KnowledgeStore(KNOWLEDGE)
        pb = store.playbook(DESC20 + " " + PAGE + " " + SOURCE,
                            category="web-auth", level=20)
        self.assertEqual(pb["sources"][0], "web-natas20-session-poison")
        joined = " ".join(pb["steps"][:4])
        self.assertIn("admin 1", joined)
        self.assertIn("myread", joined)
        self.assertIn("name=foo", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
