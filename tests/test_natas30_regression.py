"""natas30 回归：Perl DBI quote() 列表 + SQL_INTEGER 不加引号，SQL 注入读 natas31。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.natas import quote_list_injection_exec  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
PAGE = ('<form action="index.pl" method="POST">Username: <input name="username">'
        'Password: <input name="password"></form>'
        '<div id="viewsource"><a href="index-source.html">View sourcecode</a></div>')
SOURCE = ('<?perl use DBI; my $query="Select * FROM users where username =".'
          '$dbh->quote(param(\'username\'))." and password =".$dbh->quote(param(\'password\')); ?>')
DESC30 = ("这是一个授权 CTF Web 题，已知用户是natas30，password为"
          "frO4U4zCfVJXq2zG5HSVNjA46nQGzoqF，请尝试找到下一关的口令")


class TestNatas30QuoteList(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas30", "frO4U4zCfVJXq2zG5HSVNjA46nQGzoqF")
        self.addCleanup(clear_basic_auth)

    def _state(self, text=PAGE + SOURCE):
        return {"challenge": {"description": DESC30,
                              "url": "http://natas30.natas.labs.overthewire.org/"},
                "history": [{"step": 1, "action": "http_request", "observation": "ok",
                             "tool_result": {"ok": True, "output": text,
                                             "metadata": {"status": 200}}}],
                "flag_candidates": []}

    def test_quote_list_fires_for_natas30(self):
        decision = quote_list_injection_exec(self._state())
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        self.assertEqual(decision["action_input"]["timeout"], 300)
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_QUOTE_LIST_EXEC", code)
        self.assertIn('"sqli" or 1', code)
        self.assertIn("natas31", code)

    def test_not_fired_for_natas29(self):
        state = self._state()
        state["challenge"]["description"] = "已知用户是natas29，password为x"
        state["challenge"]["url"] = "http://natas29.natas.labs.overthewire.org/"
        self.assertIsNone(quote_list_injection_exec(state))

    def test_playbook_mentions_sql_integer(self):
        import json
        entry = json.loads((KNOWLEDGE / "curated" /
                            "web-natas30-quote-list-injection.json").read_text(encoding="utf-8"))
        joined = " ".join(entry["playbook"])
        self.assertIn("SQL_INTEGER", joined)
        self.assertIn("quote", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
