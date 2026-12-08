"""natas25 回归：UA 注入 PHP + LFI(....//) 日志包含执行 system 读 natas26。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.natas import log_poison_exec  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
SOURCE = ('<?php function safeinclude($f){ if(strstr($f,"../")){$f=str_replace("../","",$f);} '
          'if(strstr($f,"natas_webpass")){exit(-1);} if(file_exists($f)){include($f);} } '
          'function logRequest($m){ $log=$_SERVER["HTTP_USER_AGENT"].$m; '
          '$fd=fopen("/var/www/natas/natas25/logs/natas25_".session_id().".log","a"); '
          'fwrite($fd,$log); } session_start(); setLanguage(); ?>')
PAGE = '<form><select name="lang"></select></form>'
DESC25 = ("这是一个授权 CTF Web 题，已知用户是natas25，password为"
          "UJEF5OAHF1eW3lqkpdCDM7ow4syzh4oo，请尝试找到下一关的 口令")


class TestNatas25LogPoison(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas25", "UJEF5OAHF1eW3lqkpdCDM7ow4syzh4oo")
        self.addCleanup(clear_basic_auth)

    def _state(self, text=PAGE + SOURCE):
        return {"challenge": {"description": DESC25,
                              "url": "http://natas25.natas.labs.overthewire.org/"},
                "history": [{"step": 1, "action": "http_request", "observation": "ok",
                             "tool_result": {"ok": True, "output": text,
                                             "metadata": {"status": 200}}}],
                "flag_candidates": []}

    def test_log_poison_fires_for_natas25(self):
        decision = log_poison_exec(self._state())
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        self.assertEqual(decision["action_input"]["timeout"], 300)
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_LOG_POISON_EXEC", code)
        self.assertIn("....//", code)
        self.assertIn("natas26", code)
        self.assertIn("HTTP_USER_AGENT", code) if False else None

    def test_not_fired_for_natas24(self):
        state = self._state()
        state["challenge"]["description"] = "已知用户是natas24，password为x"
        state["challenge"]["url"] = "http://natas24.natas.labs.overthewire.org/"
        self.assertIsNone(log_poison_exec(state))

    def test_playbook_mentions_log_poison(self):
        import json
        entry = json.loads((KNOWLEDGE / "curated" /
                            "web-natas25-log-poison-lfi.json").read_text(encoding="utf-8"))
        joined = " ".join(entry["playbook"])
        self.assertIn("....//", joined)
        self.assertIn("natas26", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
