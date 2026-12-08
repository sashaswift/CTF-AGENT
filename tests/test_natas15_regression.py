"""natas15 盲注回归：exists oracle、关卡隔离、探针噪声过滤、单条目步数上限。"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.natas import clean_probe_text  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
PAGE = (
    '<form action="index.php" method="POST">Username: <input name="username"><br>'
    '<input type="submit" value="Check existence" /></form>'
)
SOURCE = (
    '<?php if(array_key_exists("username", $_REQUEST)) { '
    '$link = mysqli_connect("localhost", "natas15", "x"); '
    '$query = "SELECT * from users where username=\\"" . $_REQUEST["username"] . "\\""; '
    'if(mysqli_num_rows(mysqli_query($link, $query)) > 0) { echo "This user exists.<br>"; } '
    'else { echo "This user doesn\'t exist.<br>"; } } ?>'
)
DESC15 = "这是一个授权 CTF Web 题，已知用户是natas15，password为GB6USCJYJjwLyYhZUNkE1NwDueiTow6g，请尝试找到下一关的口令"
DESC14 = "这是一个授权 CTF Web 题，已知用户是natas14，password为A0xXu2x9FW8rb8OSQ4ei6n5VBbLUz8h8，请尝试找到下一关的口令"


class TestNatas15Knowledge(unittest.TestCase):
    def setUp(self):
        self.store = KnowledgeStore(KNOWLEDGE)

    def test_playbook_leads_with_blind_extraction(self):
        pb = self.store.playbook(DESC15 + " " + PAGE + " " + SOURCE,
                                 category="web-sql", level=15)
        self.assertEqual(pb["sources"][0], "web-natas15-blind-sql")
        joined = " ".join(pb["steps"][:4])
        self.assertIn('natas16" and 1=1#', joined)
        self.assertIn("ASCII(substr(password", joined)
        self.assertIn("run_python", joined)
        self.assertIn("requests.Session", joined)
        self.assertIn("240", joined)

    def test_generic_boolean_entry_is_triggered_by_exists_oracle(self):
        hits = self.store.match_triggers(DESC15 + " " + PAGE + " " + SOURCE,
                                         limit=5, level=15)
        ids = [hit["id"] for hit in hits]
        self.assertIn("sql-boolean-blind-injection", ids)
        entry = json.loads((KNOWLEDGE / "curated" / "sql-boolean-blind-injection.json")
                           .read_text(encoding="utf-8"))
        joined = " ".join(entry["playbook"])
        self.assertIn("1 bit oracle", joined)
        self.assertIn("一次跑完", joined)

    def test_next_level_mention_does_not_leak_entry(self):
        # natas14 页面会写 "The password for natas15 is ..."，但它仍是 14 关
        text = DESC14 + " " + SOURCE + ' echo "The password for natas15 is xxx"'
        pb = self.store.playbook(text, category="web-sql", level=14)
        self.assertNotIn("web-natas15-blind-sql", pb["sources"])

    def test_single_entry_step_cap_leaves_room_for_next_entry(self):
        pb = self.store.playbook(DESC15 + " " + PAGE + " " + SOURCE,
                                 category="web-sql", level=15)
        entry = json.loads((KNOWLEDGE / "curated" / "web-natas15-blind-sql.json")
                           .read_text(encoding="utf-8"))
        own = set(entry["playbook"])
        self.assertLessEqual(sum(1 for step in pb["steps"] if step in own), 4)
        self.assertIn("web-natas-password-hunt", pb["sources"])


class TestProbeNoise(unittest.TestCase):
    def test_probe_synthetic_sections_are_removed(self):
        text = (
            "==ROOT==\n<html>natas15</html>\n"
            "==FILES==\n<h1>404 Not Found</h1>\n"
            "==ROBOTS==\n<h1>404 Not Found</h1>\n"
            "==INDEX-SOURCE==\n<?php mysqli_connect(); ?>\n"
            "==LFI page==\n/etc/natas_webpass/natas16\n"
            "==CMDI needle ;cat==\nno output\n"
        )
        cleaned = clean_probe_text(text)
        self.assertIn("==ROOT==", cleaned)
        self.assertIn("mysqli_connect", cleaned)
        self.assertNotIn("==FILES==", cleaned)
        self.assertNotIn("==LFI", cleaned)
        self.assertNotIn("==CMDI", cleaned)
        self.assertNotIn("404 Not Found", cleaned)

    def test_plain_text_is_unchanged(self):
        text = "<html>This user exists.</html>"
        self.assertEqual(clean_probe_text(text), text)


class TestLoginEntryNoLongerMisfires(unittest.TestCase):
    def test_single_username_form_does_not_trigger_login_entry(self):
        store = KnowledgeStore(KNOWLEDGE)
        ids = [hit["id"] for hit in store.match_triggers(PAGE + SOURCE, limit=8)]
        self.assertNotIn("sql-login-constant-failure-page", ids)

    def test_password_form_still_triggers_login_entry(self):
        store = KnowledgeStore(KNOWLEDGE)
        page = PAGE.replace("</form>", '<input name="password"></form>')
        ids = [hit["id"] for hit in store.match_triggers(page + SOURCE, limit=8)]
        self.assertIn("sql-login-constant-failure-page", ids)


class TestBlindExec(unittest.TestCase):
    """确定性盲注兜底：只在 natas + 只有 username 的 Check existence 表单触发。"""

    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas15", "GB6USCJYJjwLyYhZUNkE1NwDueiTow6g")
        self.addCleanup(clear_basic_auth)

    def _state(self, page):
        return {
            "challenge": {"description": DESC15,
                          "url": "http://natas15.natas.labs.overthewire.org/"},
            "history": [{"step": 1, "action": "run_command", "observation": "ok",
                         "tool_result": {"ok": True, "output": page, "metadata": {}}}],
            "flag_candidates": [],
        }

    def test_fires_once_with_session_and_long_timeout(self):
        from utils.natas import blind_exec
        decision = blind_exec(self._state(PAGE))
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_BLIND_EXEC", code)
        self.assertIn("requests.Session", code)
        self.assertIn("ASCII(substr(password", code)
        self.assertIn("natas16", code)
        self.assertEqual(decision["action_input"]["timeout"], 300)

        self._state(PAGE)["history"].append({
            "step": 2, "action": "run_python", "observation": "ok",
            "tool_result": {"ok": True, "output": "", "metadata": {}},
            "action_input": decision["action_input"],
        })
        # 已执行过 → 不重复
        state = self._state(PAGE)
        state["history"].append({
            "step": 2, "action": "run_python", "observation": "ok",
            "tool_result": {"ok": True, "output": "", "metadata": {}},
            "action_input": decision["action_input"],
        })
        self.assertIsNone(blind_exec(state))

    def test_not_fired_for_password_login_form(self):
        from utils.natas import blind_exec
        login = PAGE.replace("</form>", '<input name="password" type="password"></form>')
        self.assertIsNone(blind_exec(self._state(login)))

    def test_not_fired_for_non_natas(self):
        from utils.natas import blind_exec
        state = self._state(PAGE)
        state["challenge"]["description"] = "普通 Web 题"
        state["challenge"]["url"] = "http://example.com/"
        self.assertIsNone(blind_exec(state))


if __name__ == "__main__":
    unittest.main(verbosity=2)
