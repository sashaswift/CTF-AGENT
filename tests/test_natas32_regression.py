"""natas32 回归：ARGV 文件句柄注入执行 webroot SUID getpassword 读 natas33。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.natas import getpassword_exec  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
PAGE = ('<form action="index.pl" method="post" enctype="multipart/form-data">'
        '<h2> CSV2HTML</h2>'
        'This time you need to prove that you got code exec. There is a binary in the webroot that you need to execute.'
        'Browse <input type="file" name="file">'
        '<input type="submit" value="Upload" name="submit"></form>')
DESC32 = ("这是一个授权 CTF Web 题，已知用户是natas32，password为"
          "Rc3837d6qd3KoW0R2IgKssMXRX06btgY，请尝试找到下一关的口令")


class TestNatas32Getpassword(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas32", "Rc3837d6qd3KoW0R2IgKssMXRX06btgY")
        self.addCleanup(clear_basic_auth)

    def _state(self, text=PAGE):
        return {"challenge": {"description": DESC32,
                              "url": "http://natas32.natas.labs.overthewire.org/"},
                "history": [{"step": 1, "action": "http_request", "observation": "ok",
                             "tool_result": {"ok": True, "output": text,
                                             "metadata": {"status": 200}}}],
                "flag_candidates": []}

    def test_getpassword_fires_for_natas32(self):
        decision = getpassword_exec(self._state())
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        self.assertEqual(decision["action_input"]["timeout"], 300)
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_GETPASSWORD_EXEC", code)
        self.assertIn("./getpassword", code)

    def test_not_fired_for_natas31(self):
        state = self._state()
        state["challenge"]["description"] = "已知用户是natas31，password为x"
        state["challenge"]["url"] = "http://natas31.natas.labs.overthewire.org/"
        self.assertIsNone(getpassword_exec(state))

    def test_playbook_mentions_getpassword(self):
        import json
        entry = json.loads((KNOWLEDGE / "curated" /
                            "web-natas32-argv-getpassword.json").read_text(encoding="utf-8"))
        joined = " ".join(entry["playbook"])
        self.assertIn("getpassword", joined)
        self.assertIn("ARGV", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
