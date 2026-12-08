"""natas31 回归：上传 file=ARGV + URL @ARGV 管道命令，Perl <> 读 natas32。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.natas import argv_upload_exec  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
PAGE = ('<form action="index.pl" method="post" enctype="multipart/form-data">'
        '<h2> CSV2HTML</h2>'
        'Browse <input type="file" name="file">'
        '<input type="submit" value="Upload" name="submit"></form>'
        '<div id="viewsource"><a href="index-source.html">View sourcecode</a></div>')
DESC31 = ("这是一个授权 CTF Web 题，已知用户是natas31，password为"
          "aQzrirxwd2Wiaoq8HnSjcc8IUWlxdd1z，请尝试找到下一关的口令")


class TestNatas31Argv(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas31", "aQzrirxwd2Wiaoq8HnSjcc8IUWlxdd1z")
        self.addCleanup(clear_basic_auth)

    def _state(self, text=PAGE):
        return {"challenge": {"description": DESC31,
                              "url": "http://natas31.natas.labs.overthewire.org/"},
                "history": [{"step": 1, "action": "http_request", "observation": "ok",
                             "tool_result": {"ok": True, "output": text,
                                             "metadata": {"status": 200}}}],
                "flag_candidates": []}

    def test_argv_upload_fires_for_natas31(self):
        decision = argv_upload_exec(self._state())
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        self.assertEqual(decision["action_input"]["timeout"], 300)
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_ARGV_UPLOAD_EXEC", code)
        self.assertIn("ARGV", code)
        self.assertIn("natas32", code)

    def test_not_fired_for_natas30(self):
        state = self._state()
        state["challenge"]["description"] = "已知用户是natas30，password为x"
        state["challenge"]["url"] = "http://natas30.natas.labs.overthewire.org/"
        self.assertIsNone(argv_upload_exec(state))

    def test_playbook_mentions_argv(self):
        import json
        entry = json.loads((KNOWLEDGE / "curated" /
                            "web-natas31-argv-filehandle.json").read_text(encoding="utf-8"))
        joined = " ".join(entry["playbook"])
        self.assertIn("ARGV", joined)
        self.assertIn("while(<$file>)", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
