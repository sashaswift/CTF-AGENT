"""natas16 命令注入回归：过滤 ;|&`'\" 时用 $()+换行 if 做布尔 oracle。"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.natas import cmd_exec  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
PAGE = ('<form>Find words containing: <input name=needle>'
        '<input type=submit name=submit value=Search></form>')
SOURCE = ('<?php $key=$_REQUEST["needle"]; '
          'if(preg_match(\'/[;|&`\\\'"]/\',$key)){print "illegal";} '
          'else{passthru("grep -i \\"$key\\" dictionary.txt");} ?>')
DESC = ("这是一个授权 CTF Web 题，已知用户是natas16，password为"
        "Xm6XEeRN3zsGjRDqBPmuqAVV65k7e3Gb，请尝试找到下一关的 口令")


class TestNatas16CmdExec(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas16", "Xm6XEeRN3zsGjRDqBPmuqAVV65k7e3Gb")
        self.addCleanup(clear_basic_auth)

    def _state(self, text=PAGE + SOURCE):
        return {"challenge": {"description": DESC,
                              "url": "http://natas16.natas.labs.overthewire.org/"},
                "history": [{"step": 1, "action": "http_request", "observation": "ok",
                             "tool_result": {"ok": True, "output": text, "metadata": {"status": 200}}}],
                "flag_candidates": []}

    def test_fires_once_for_natas16(self):
        decision = cmd_exec(self._state())
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        self.assertEqual(decision["action_input"]["timeout"], 300)
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_CMD_EXEC", code)
        self.assertIn("grep -q", code)
        self.assertIn("natas17", code)
        self.assertIn("$(if", code)

        state = self._state()
        state["history"].append({"step": 2, "action": "run_python", "observation": "ok",
                                 "tool_result": {"ok": True, "output": "", "metadata": {}},
                                 "action_input": decision["action_input"]})
        self.assertIsNone(cmd_exec(state))

    def test_not_fired_without_passthru(self):
        self.assertIsNone(cmd_exec(self._state("<form><input name=needle></form>")))

    def test_not_fired_for_non_natas(self):
        state = self._state()
        state["challenge"]["description"] = "普通命令注入题"
        state["challenge"]["url"] = "http://example.com/"
        self.assertIsNone(cmd_exec(state))

    def test_playbook_leads_with_newline_oracle(self):
        store = KnowledgeStore(KNOWLEDGE)
        pb = store.playbook(DESC + " " + PAGE + " " + SOURCE,
                            category="web-command-injection", level=16)
        self.assertEqual(pb["sources"][0], "web-natas16-command-injection")
        joined = " ".join(pb["steps"][:4])
        self.assertIn("$(if grep -q", joined)
        self.assertIn("then printf African", joined)
        self.assertIn("换行", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
