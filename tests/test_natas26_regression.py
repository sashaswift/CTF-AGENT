"""natas26 回归：drawing cookie 反序列化 Logger，__destruct 写 webshell 执行读 natas27。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.natas import object_injection_exec  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
SOURCE = ('<?php class Logger{ private $logFile; private $initMsg; private $exitMsg; '
          'function __destruct(){ $fd=fopen($this->logFile,"a+"); fwrite($fd,$this->exitMsg); fclose($fd); } } '
          'function drawFromUserdata($img){ if(array_key_exists("drawing",$_COOKIE)){ '
          '$drawing=unserialize(base64_decode($_COOKIE["drawing"])); } } ?>')
PAGE = '<form><input name="x1"><input name="y1"><input name="x2"><input name="y2"></form>'
DESC26 = ("这是一个授权 CTF Web 题，已知用户是natas26，password为"
          "3CApdpjqI4UYPxY8mHQWUdFPGH9BoUTT，请尝试找到下一关的口令")


class TestNatas26ObjectInjection(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas26", "3CApdpjqI4UYPxY8mHQWUdFPGH9BoUTT")
        self.addCleanup(clear_basic_auth)

    def _state(self, text=PAGE + SOURCE):
        return {"challenge": {"description": DESC26,
                              "url": "http://natas26.natas.labs.overthewire.org/"},
                "history": [{"step": 1, "action": "http_request", "observation": "ok",
                             "tool_result": {"ok": True, "output": text,
                                             "metadata": {"status": 200}}}],
                "flag_candidates": []}

    def test_object_injection_fires_for_natas26(self):
        decision = object_injection_exec(self._state())
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        self.assertEqual(decision["action_input"]["timeout"], 300)
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_OBJECT_INJECTION_EXEC", code)
        self.assertIn("Logger", code)
        self.assertIn("natas27", code)

    def test_not_fired_for_natas25(self):
        state = self._state()
        state["challenge"]["description"] = "已知用户是natas25，password为x"
        state["challenge"]["url"] = "http://natas25.natas.labs.overthewire.org/"
        self.assertIsNone(object_injection_exec(state))

    def test_playbook_mentions_deserialize(self):
        import json
        entry = json.loads((KNOWLEDGE / "curated" /
                            "web-natas26-object-injection.json").read_text(encoding="utf-8"))
        joined = " ".join(entry["playbook"])
        self.assertIn("unserialize", joined)
        self.assertIn("__destruct", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
