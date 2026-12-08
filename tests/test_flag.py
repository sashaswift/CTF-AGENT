"""Flag 提取回归测试：方括号格式（vmc[...]）与误报控制。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.flag import (DEFAULT_PREFIXES, collect_natas_passwords, extract_flags,
                        extract_flags_recursive, is_natas_challenge, set_flag_prefixes,
                        set_natas_known, set_natas_mode)  # noqa: E402


class TestFlagExtraction(unittest.TestCase):
    def tearDown(self):
        set_flag_prefixes(None)

    def test_square_bracket_vmc(self):
        self.assertEqual(extract_flags("ok: vmc{hello_world}"), ["vmc{hello_world}"])
        self.assertEqual(extract_flags("the flag is VMC[a_b-c] here"), ["VMC[a_b-c]"])

    def test_both_bracket_styles_for_same_prefix(self):
        """vmc{} 与 vmc[] 都要能识别（大小写不敏感）。"""
        cases = {
            "vmc{abc}": "vmc{abc}",
            "VMC{abc}": "VMC{abc}",
            "vmc[abc]": "vmc[abc]",
            "VMC[abc]": "VMC[abc]",
            "vmc{a-b_c.123}": "vmc{a-b_c.123}",
            "VMC[a-b_c.123]": "VMC[a-b_c.123]",
        }
        for text, expected in cases.items():
            self.assertEqual(extract_flags(text), [expected], text)

    def test_brackets_must_be_paired(self):
        """vmc{a] / vmc[a} 不是合法 flag，不应被匹配。"""
        self.assertEqual(extract_flags("vmc{a]"), [])
        self.assertEqual(extract_flags("vmc[a}"), [])

    def test_unclosed_and_empty(self):
        self.assertEqual(extract_flags("vmc[abc"), [])
        self.assertEqual(extract_flags("vmc{abc"), [])
        self.assertEqual(extract_flags("vmc{}"), [])
        self.assertEqual(extract_flags("vmc[]"), [])

    def test_content_with_spaces_is_not_a_flag(self):
        self.assertEqual(extract_flags("vmc[a b]"), [])

    def test_vmc_braces(self):
        self.assertEqual(extract_flags("VMC{Hello}"), ["VMC{Hello}"])

    def test_classic_flag_braces(self):
        self.assertEqual(extract_flags("flag{abc123}"), ["flag{abc123}"])
        self.assertEqual(extract_flags("CTF{abc123}"), ["CTF{abc123}"])

    def test_array_index_is_not_a_flag(self):
        """方括号只对已知前缀生效，避免把 arr[10] 当成 flag。"""
        self.assertEqual(extract_flags("arr[10] = data[i]"), [])
        self.assertEqual(extract_flags("x = a[0] + b[1]"), [])

    def test_custom_prefix(self):
        set_flag_prefixes(("abc",))
        self.assertEqual(extract_flags("abc{xyz}"), ["abc{xyz}"])
        self.assertEqual(extract_flags("abc[xyz]"), ["abc[xyz]"])
        # 自定义前缀后，非 abc 前缀（花/方括号）都不再命中
        self.assertEqual(extract_flags("vmc[xyz]"), [])
        self.assertEqual(extract_flags("vmc{xyz}"), [])

    def test_unknown_prefix_not_detected(self):
        """只认已知前缀；未知前缀（含通用占位文本）不再被当成 flag。"""
        self.assertEqual(extract_flags("myctf{hello}"), [])
        self.assertEqual(extract_flags("foo{bar}"), [])

    def test_syc_is_not_valid_prefix(self):
        """Syc 不是平台认可的 flag 前缀；只认 flag/ctf/ctf2/vmc 等。"""
        self.assertEqual(extract_flags("Syc{cat_cat_cat_cat}"), [])

    def test_recursive_extracts_flag_from_base64(self):
        """php://filter 把 flag 藏在 base64 里：recursive 自动解码再找，普通提取漏掉。"""
        import base64 as _b64
        b64 = _b64.b64encode(b'<?php echo "Can you find out the flag?"; //CTF2{172cf7bf-56df-499d-ab40-47ea736418ee}').decode()
        obs = '<meta charset="utf8">\n' + b64
        self.assertEqual(extract_flags_recursive(obs), ["CTF2{172cf7bf-56df-499d-ab40-47ea736418ee}"])
        self.assertEqual(extract_flags(obs), [])

    def test_recursive_extracts_flag_from_rot13(self):
        """ROT13 编码的 flag（synt{...}=flag{...}）：recursive 自动解码再找。"""
        s = "synt{5pq1004q-86n5-46q8-o720-oro5on0417r1}"
        self.assertEqual(extract_flags(s), [])
        self.assertEqual(extract_flags_recursive(s), ["flag{5cd1004d-86a5-46d8-b720-beb5ba0417e1}"])

    def test_natas_mode_gated(self):
        """natas_mode 关闭时不提取无前缀 32 字符（普通题不受影响）；开启才提取。"""
        set_natas_known([])
        set_natas_mode(False)
        page = "The password for natas3 is <b>g9D9cREhslqBKzcA2c7Tf75pPkmVHvGa</b>"
        self.assertEqual(extract_flags_recursive(page), [])
        self.assertFalse(is_natas_challenge("普通 web 题"))
        self.assertTrue(is_natas_challenge("natas3 通关口令"))
        self.assertTrue(is_natas_challenge("OverTheWire 下一关"))
        set_natas_mode(True)
        got = extract_flags_recursive(page)
        self.assertIn("g9D9cREhslqBKzcA2c7Tf75pPkmVHvGa", got)
        set_natas_mode(False)

    def test_natas_natas_prefix_form(self):
        """natas<N>:<32字符> 形式优先提取。"""
        set_natas_known([])
        set_natas_mode(True)
        pw = "0123456789ABCDEFGHIJKLMNOPQRSTUV"  # 恰好 32 字符
        page = "<!-- natas4:" + pw + " -->"
        got = extract_flags_recursive(page)
        self.assertIn(pw, got)
        set_natas_mode(False)

    def test_natas_excludes_known_current_password(self):
        """当前关口令（描述里给的）被排除；新出现的下一关口令才被提取。重跑同关也可重新提取。"""
        cur = "K30JrSRHzjxq3paUQuwozY4MNvmNFyhI"  # 当前关 32 字符（大写+小写+数字）
        nxt = "ugXL95KQmUAJJj6bMezOlBNDyI9Imwkc"  # 下一关 32 字符
        set_natas_mode(True)
        set_natas_known(collect_natas_passwords("natas1 password为" + cur))
        # 页面回显了当前口令 + 新的下一关口令
        page = f"<!-- natas1:{cur} --> the password for natas2 is {nxt}"
        got = extract_flags_recursive(page)
        self.assertIn(nxt, got)
        self.assertNotIn(cur, got)  # 当前口令被排除
        # 重跑同一关：同一描述 → 同一排除集 → 仍能提取下一关口令
        set_natas_known(collect_natas_passwords("natas1 password为" + cur))
        got2 = extract_flags_recursive(page)
        self.assertIn(nxt, got2)
        self.assertNotIn(cur, got2)
        set_natas_known([])
        set_natas_mode(False)

    def test_natas_symbol_password_is_extracted(self):
        """natas 口令可能含 ~ 等符号（natas16 → natas17），不能只匹配 [A-Za-z0-9]。"""
        set_natas_mode(True)
        set_natas_known([])
        pw = "xM6xEErN3~sGJrDqBpMuqAvv65K7E3GB"
        got = extract_flags_recursive("POS 32 " + pw + "\nRESULT: " + pw)
        self.assertIn(pw, got)
        set_natas_mode(False)

    def test_natas_html_highlight_fragments_are_not_passwords(self):
        """源码高亮页里的 32 字符片段（含 < > " & ; =）不能被当成 natas 口令。"""
        set_natas_mode(True)
        set_natas_known([])
        html = ('#0000BB">&lt;?=$data</span><span '
                '#0000BB">json_decode</span><span '
                '#0000BB">&lt;?=$text&nbsp;</span><span')
        self.assertEqual(extract_flags_recursive(html), [])
        set_natas_mode(False)

    def test_ctf2_platform_flag(self):
        """本平台真实 flag 形如 CTF2{...}（ctf2 前缀）。"""
        self.assertEqual(extract_flags("CTF2{aaddd074}"), ["CTF2{aaddd074}"])

    def test_default_prefixes_include_vmc(self):
        self.assertIn("vmc", DEFAULT_PREFIXES)


if __name__ == "__main__":
    unittest.main(verbosity=2)
