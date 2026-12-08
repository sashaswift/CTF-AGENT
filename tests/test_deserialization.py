"""反序列化专项：路由纠偏 + 长度错位过滤器分析器。

对应 2026-11-18 12:11 那次失败的靶场（PHP serialize + str_replace('easy','ez')）。
当时 agent 卡在 “prefix len 19 为奇数、2k 恒偶” 上放弃——本测试保证：
1. 路由不再把它判成 web-sql；
2. 技能分析器会自己把 k / 填充长度算出来（正是它没算出来的那一步）。
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.router import classify  # noqa: E402
from utils.skill_ext import available_detectors, run_detectors  # noqa: E402

PHP_SOURCE = """<?php
highlight_file(__FILE__);

class getflag
{
    public $file;

    public function __destruct()
    {
        if ($this->file === "flag.php") {
            echo file_get_contents($this->file);
        }
    }
}

class tmp
{
    public $str1;
    public $str2;

    public function __construct($str1, $str2)
    {
        $this->str1 = $str1;
        $this->str2 = $str2;
    }

}

$str1 = $_POST['easy'];
$str2 = $_POST['ez'];
$data = serialize(new tmp($str1, $str2));
$data = str_replace("easy", "ez", $data);
unserialize($data);
"""

PAGE = {
    "step": 3,
    "action": "run_command",
    "action_input": {"command": "curl -s http://target/ | sed ..."},
    "observation": PHP_SOURCE,
}


class TestRoute(unittest.TestCase):
    def test_deserialization_not_sql(self):
        route = classify({"description": "这是一个授权 CTF Web 题，请尝试找到 flag。",
                          "url": "http://172.17.0.13:12320/"}, [PAGE])
        self.assertEqual(route["category"], "web-deserialization", route)
        self.assertEqual(route["skill"], "deserialization")

    def test_highlight_file_is_source_disclosure(self):
        route = classify({"description": "看源码"},
                         [{"step": 1, "observation": "<?php highlight_file(__FILE__); ..."}])
        self.assertIn(route["category"], {"web-source-disclosure", "web-deserialization"})


class TestLengthShrinkDetector(unittest.TestCase):
    def setUp(self):
        self.facts = {"responses": {}}
        self.history = [PAGE]

    def test_detector_registered(self):
        self.assertIn("deserialization", available_detectors())

    def test_solves_offset_equation(self):
        notes = run_detectors(self.history, self.facts, ["deserialization"])
        self.assertTrue(notes["notes"], "分析器应给出结论")
        text = notes["notes"][0]
        # 正是 agent 没算出来的那一步：把长度 pad 到 3 位数 ⇒ k=10
        self.assertIn("缩短 2 字节", text)
        self.assertIn("×10", text)
        self.assertIn("100", text)
        self.assertEqual(notes["data"]["layout"][0], 10)
        self.assertEqual(notes["data"]["layout"][1], 100)

    def test_gadget_template(self):
        notes = run_detectors(self.history, self.facts, ["deserialization"])
        self.assertEqual(notes["data"]["gadget"],
                         'O:7:"getflag":1:{s:4:"file";s:8:"flag.php";}')
        self.assertIn("payload 模板", " ".join(notes["notes"]))

    def test_bypass_lab_not_applicable_note(self):
        notes = run_detectors(self.history, self.facts, ["deserialization"])
        self.assertIn("bypass_lab 不适用", " ".join(notes["notes"]))

    def test_no_source_no_note(self):
        notes = run_detectors([{"step": 1, "observation": "hello"}], {}, ["deserialization"])
        self.assertEqual(notes["notes"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
