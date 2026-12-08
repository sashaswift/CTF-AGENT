"""natas 凭据解析回归：口令可能含 ~ 等符号，不能只匹配 [A-Za-z0-9]。"""

from __future__ import annotations

import base64
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.auth import basic_auth_creds, basic_auth_header, clear_basic_auth  # noqa: E402
from utils.natas import auth_failure, auth_hint, setup  # noqa: E402

NATAS16 = ("这是一个授权 CTF Web 题，已知用户是natas16，password为"
           "xM6xEErN3~sGJrDqBpMuqAvv65K7E3GB，请尝试找到下一关的 口令")
NATAS15 = ("这是一个授权 CTF Web 题，已知用户是natas15，password为"
           "GB6USCJYJjwLyYhZUNkE1NwDueiTow6g，请尝试找到下一关口令")


class TestNatasCredentials(unittest.TestCase):
    def tearDown(self):
        clear_basic_auth()

    def test_password_with_symbol_is_parsed(self):
        setup({"description": NATAS16})
        self.assertEqual(basic_auth_creds(),
                         ("natas16", "xM6xEErN3~sGJrDqBpMuqAvv65K7E3GB"))
        header = basic_auth_header() or ""
        decoded = base64.b64decode(header.split(" ", 1)[1]).decode()
        self.assertEqual(decoded, "natas16:xM6xEErN3~sGJrDqBpMuqAvv65K7E3GB")

    def test_plain_alnum_password_still_parsed(self):
        setup({"description": NATAS15})
        self.assertEqual(basic_auth_creds(),
                         ("natas15", "GB6USCJYJjwLyYhZUNkE1NwDueiTow6g"))

    def test_missing_password_is_reported(self):
        desc = "已知用户是natas16，password见上一关，请尝试找到下一关口令"
        setup({"description": desc})
        self.assertIsNone(basic_auth_creds())
        state = {"challenge": {"description": desc, "url": "http://natas16.natas.labs.overthewire.org/"},
                 "history": []}
        self.assertIn("未从题目描述解析到", auth_hint(state))

    def test_auth_failure_mentions_parse_problem(self):
        desc = "已知用户是natas16，password见上一关，请尝试找到下一关口令"
        setup({"description": desc})
        state = {"challenge": {"description": desc, "url": "http://natas16.natas.labs.overthewire.org/"},
                 "history": [{"action": "http_request", "observation": "401 Unauthorized",
                              "tool_result": {"ok": True, "output": "401 Unauthorized",
                                              "metadata": {"status": 401}}}] * 3}
        msg = auth_failure(state) or ""
        self.assertIn("未从题目描述解析到", msg)


if __name__ == "__main__":
    unittest.main(verbosity=2)
