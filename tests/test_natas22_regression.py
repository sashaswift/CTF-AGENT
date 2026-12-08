"""natas22 回归：?revelio 在 302 后仍输出下一关口令，读 body 即可。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.natas import revelio_exec  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
PAGE = ('<p>You are logged in as a regular user...</p>')
SOURCE = ('<?php session_start(); '
          'if(array_key_exists("revelio",$_GET)){ if(!($_SESSION and $_SESSION["admin"]==1)) '
          'header("Location: /"); print "Password: censored"; } ?>')
DESC22 = ("这是一个授权 CTF Web 题，已知用户是natas22，password为"
          "964laB0r7TuDqJj5b3HFtwsQoc0GhjBF，请尝试找到下一关的 口令")


class TestNatas22Revelio(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas22", "964laB0r7TuDqJj5b3HFtwsQoc0GhjBF")
        self.addCleanup(clear_basic_auth)

    def _state(self, text=PAGE + SOURCE):
        return {"challenge": {"description": DESC22,
                              "url": "http://natas22.natas.labs.overthewire.org/"},
                "history": [{"step": 1, "action": "http_request", "observation": "ok",
                             "tool_result": {"ok": True, "output": text,
                                             "metadata": {"status": 200}}}],
                "flag_candidates": []}

    def test_revelio_fires_for_natas22(self):
        decision = revelio_exec(self._state())
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        self.assertEqual(decision["action_input"]["timeout"], 300)
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_REVELIO_EXEC", code)
        self.assertIn("allow_redirects=False", code)
        self.assertIn("revelio", code)

    def test_not_fired_for_natas21(self):
        state = self._state()
        state["challenge"]["description"] = "已知用户是natas21，password为x"
        state["challenge"]["url"] = "http://natas21.natas.labs.overthewire.org/"
        self.assertIsNone(revelio_exec(state))

    def test_playbook_leads_with_revelio(self):
        store = KnowledgeStore(KNOWLEDGE)
        pb = store.playbook(DESC22 + " " + PAGE + " " + SOURCE,
                            category="web-auth", level=22)
        self.assertIn("web-natas22-revelio", pb["sources"])
        import json
        entry = json.loads((KNOWLEDGE / "curated" /
                            "web-natas22-revelio.json").read_text(encoding="utf-8"))
        joined = " ".join(entry["playbook"])
        self.assertIn("revelio", joined)
        self.assertIn("allow_redirects=False", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
