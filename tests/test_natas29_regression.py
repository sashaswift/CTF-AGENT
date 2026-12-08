"""natas29 回归：index.pl file 参数 Perl open() 管道注入（|cmd%00）读 natas30。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.natas import perl_pipe_exec  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
PAGE = ('<form action="index.pl" method="GET"><select name="file">'
        '<option value="perl underground">perl underground</option></select></form>'
        '<div id="viewsource">c4n Y0 h4z s4uc3?</div>')
DESC29 = ("这是一个授权 CTF Web 题，已知用户是natas29，password为"
          "hwgoYUiGWoSZAqphtCAZf7u1jS16KEah，请尝试找到下一关的口令")


class TestNatas29PerlPipe(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas29", "hwgoYUiGWoSZAqphtCAZf7u1jS16KEah")
        self.addCleanup(clear_basic_auth)

    def _state(self, text=PAGE):
        return {"challenge": {"description": DESC29,
                              "url": "http://natas29.natas.labs.overthewire.org/"},
                "history": [{"step": 1, "action": "http_request", "observation": "ok",
                             "tool_result": {"ok": True, "output": text,
                                             "metadata": {"status": 200}}}],
                "flag_candidates": []}

    def test_perl_pipe_fires_for_natas29(self):
        decision = perl_pipe_exec(self._state())
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        self.assertEqual(decision["action_input"]["timeout"], 300)
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_PERL_PIPE_EXEC", code)
        self.assertIn("nat$(:)as", code)
        self.assertIn("natas30", code)

    def test_not_fired_for_natas28(self):
        state = self._state()
        state["challenge"]["description"] = "已知用户是natas28，password为x"
        state["challenge"]["url"] = "http://natas28.natas.labs.overthewire.org/"
        self.assertIsNone(perl_pipe_exec(state))

    def test_playbook_mentions_pipe_injection(self):
        import json
        entry = json.loads((KNOWLEDGE / "curated" /
                            "web-natas29-perl-open-pipe.json").read_text(encoding="utf-8"))
        joined = " ".join(entry["playbook"])
        self.assertIn("open()", joined)
        self.assertIn("nat$(:)as", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
