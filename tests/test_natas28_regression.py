"""natas28 回归：AES-CBC 加密 query，块拼接绕过转义 UNION SELECT 读 natas29。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.natas import cbc_splice_exec  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
PAGE = ('<h2>Whack Computer Joke Database</h2>'
        '<form action="index.php" method="POST">Search: <input name="query">'
        '<input type="submit" value="search" /></form>'
        '<div id="viewsource">sorry, we are currently out of sauce</div>')
DESC28 = ("这是一个授权 CTF Web 题，已知用户是natas28，password为"
          "Hy5wZLfVml7jnGmuvfbilRTUUkk29Dv3，请尝试找到下一关的口令")


class TestNatas28CbcSplice(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas28", "Hy5wZLfVml7jnGmuvfbilRTUUkk29Dv3")
        self.addCleanup(clear_basic_auth)

    def _state(self, text=PAGE):
        return {"challenge": {"description": DESC28,
                              "url": "http://natas28.natas.labs.overthewire.org/"},
                "history": [{"step": 1, "action": "http_request", "observation": "ok",
                             "tool_result": {"ok": True, "output": text,
                                             "metadata": {"status": 200}}}],
                "flag_candidates": []}

    def test_cbc_splice_fires_for_natas28(self):
        decision = cbc_splice_exec(self._state())
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        self.assertEqual(decision["action_input"]["timeout"], 300)
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_CBC_SPLICE_EXEC", code)
        self.assertIn("UNION SELECT password from users", code)
        self.assertIn("search.php", code)

    def test_not_fired_for_natas27(self):
        state = self._state()
        state["challenge"]["description"] = "已知用户是natas27，password为x"
        state["challenge"]["url"] = "http://natas27.natas.labs.overthewire.org/"
        self.assertIsNone(cbc_splice_exec(state))

    def test_playbook_mentions_block_splice(self):
        import json
        entry = json.loads((KNOWLEDGE / "curated" /
                            "web-natas28-cbc-splice.json").read_text(encoding="utf-8"))
        joined = " ".join(entry["playbook"])
        self.assertIn("块拼接", joined)
        self.assertIn("UNION SELECT", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
