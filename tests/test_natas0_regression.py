"""natas0 回归：题目描述 "用户和密码都是natas0"，密码=用户=natas0（非 32 位）。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.auth import basic_auth_creds, clear_basic_auth  # noqa: E402
from utils.flag import is_natas_challenge  # noqa: E402
from utils.natas import setup as natas_setup  # noqa: E402

DESC0 = ("这是一个授权 CTF Web 题，已知natas0的用户和密码都是natas0请尝试找到下一关的口令")
URL0 = "http://natas0.natas.labs.overthewire.org/"


class TestNatas0Creds(unittest.TestCase):
    def tearDown(self):
        clear_basic_auth()

    def test_natas0_parses_short_password(self):
        natas_setup({"description": DESC0, "url": URL0})
        self.assertEqual(basic_auth_creds(), ("natas0", "natas0"))

    def test_natas0_url_also_parsed(self):
        natas_setup({"description": DESC0, "url": URL0})
        self.assertEqual(basic_auth_creds(), ("natas0", "natas0"))

    def test_other_level_still_32char(self):
        # natas15 的 ~ 口令解析不受影响
        natas_setup({"description": "已知用户是natas15，password为"
                     "xM6xEErN3~sGJrDqBpMuqAvv65K7E3GB，请尝试找到下一关的 口令"})
        self.assertEqual(basic_auth_creds(),
                         ("natas15", "xM6xEErN3~sGJrDqBpMuqAvv65K7E3GB"))

    def test_generic_ctf_not_natas(self):
        # 只有 "下一关" 的普通 CTF 提示（如 dasctf 题）不应被当成 natas
        self.assertFalse(is_natas_challenge(
            "这是一个授权 CTF Web 题，请尝试找到下一关的口令"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
