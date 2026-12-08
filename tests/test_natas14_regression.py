"""natas14 失败回归：关卡级知识隔离 + 双引号登录注入起手式。"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.knowledge import KnowledgeStore  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
CHALLENGE = {
    "description": "这是一个授权 CTF Web 题，已知用户是natas14，password为A0xXu2x9FW8rb8OSQ4ei6n5VBbLUz8h8，请尝试找到下一关的口令",
    "url": "http://natas14.natas.labs.overthewire.org/",
}
SOURCE = (
    "<?php if( array_key_exists ( \"username\" , $_REQUEST )) { "
    "$link = mysqli_connect ( 'localhost' , 'natas14' , 'x' ); "
    "mysqli_select_db ( $link , 'natas14' ); "
    "$query = \"SELECT * from users where username=\\\"\" . $_REQUEST[\"username\"] . \"\\\" and password=\\\"\" . $_REQUEST[\"password\"] . \"\\\"\"; "
    "if( array_key_exists ( \"debug\" , $_GET )) { echo \"Executing query: $query <br>\" ; } "
    "if( mysqli_num_rows ( mysqli_query ( $link , $query )) > 0 ) { "
    "echo \"Successful login! The password for natas15 is ...\" ; } } ?>"
)


class TestNatas14Knowledge(unittest.TestCase):
    def setUp(self):
        self.store = KnowledgeStore(KNOWLEDGE)

    def test_playbook_leads_with_double_quote_payload(self):
        text = CHALLENGE["description"] + " " + SOURCE
        pb = self.store.playbook(text, category="web-sql")
        self.assertEqual(pb["sources"][0], "web-natas14-sql-login")
        joined = " ".join(pb["steps"][:4])
        self.assertIn('" OR 1=1 #', joined)
        self.assertIn("debug", joined)
        self.assertIn("不要用单引号", joined)

    def test_search_prefers_current_level_entry(self):
        hits = self.store.search("web-sql CTF 题。" + CHALLENGE["description"])
        self.assertEqual(hits[0]["id"], "web-natas14-sql-login")

    def test_level_scoped_entries_do_not_leak(self):
        # natas12 查询不能拿到 natas14 / natas11 的专用条目
        ids12 = [hit["id"] for hit in self.store.search("web-upload CTF 题。natas12 上传口令")]
        self.assertNotIn("web-natas14-sql-login", ids12)
        self.assertNotIn("web-natas-xor-cookie", ids12)
        # natas14 查询不能拿到 natas11/natas12 的专用条目
        ids14 = [hit["id"] for hit in self.store.search("web-sql CTF 题。" + CHALLENGE["description"])]
        self.assertNotIn("web-natas-xor-cookie", ids14)
        self.assertNotIn("web-natas-upload-hidden-filename", ids14)

    def test_generic_entries_still_available_for_other_sql(self):
        hits = self.store.match_triggers("登录表单 Hack admin password username password submit")
        ids = [hit["id"] for hit in hits]
        self.assertIn("sql-login-constant-failure-page", ids)

    def test_generic_sql_playbook_no_longer_suggests_comment_bypass_by_default(self):
        entry = json.loads((KNOWLEDGE / "curated" / "sql-login-constant-failure-page.json")
                           .read_text(encoding="utf-8"))
        first = entry["playbook"][0]
        self.assertIn("确认有黑名单", first)


if __name__ == "__main__":
    unittest.main(verbosity=2)
