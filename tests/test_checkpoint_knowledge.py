"""checkpoint_knowledge 蒸馏器回归：只新增知识、合法正则、成功/失败判定正确。"""

from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils import checkpoint_knowledge as ck  # noqa: E402


class TestCheckpointKnowledge(unittest.TestCase):
    def test_success_distills_entry(self):
        # 大模型解出的 dasctf SQL 注入关卡
        with tempfile.TemporaryDirectory() as td:
            out = ck.write(r"checkpoints\run_20261208_205953.json", dest_dir=Path(td))
            self.assertIsNotNone(out)
            e = json.loads(Path(out).read_text(encoding="utf-8"))
            self.assertEqual(e["category"], "web-sql")
            self.assertEqual(e["skill"], "sql-injection")
            self.assertTrue(e["playbook"])
            for t in e["triggers"]:
                re.compile(t)  # 必须可编译
        blob = json.dumps(e, ensure_ascii=False).lower()
        # 只记录手法，不得含具体 flag / 靶机 URL
        self.assertNotIn("source_checkpoint", e)
        self.assertNotIn("ctf2{", blob)
        self.assertNotIn("dasctf", blob)
        self.assertIn("union", e["triggers"][0])

    def test_failed_checkpoint_returns_none(self):
        # natas13 未解出（20 步耗尽）→ 不应蒸馏
        self.assertIsNone(ck.write(r"checkpoints\run_20261207_215032.json",
                                   dest_dir=Path(tempfile.mkdtemp())))

    def test_stable_id(self):
        e1 = ck.extract(json.loads(Path(r"checkpoints\run_20261208_205953.json").read_text(encoding="utf-8")))
        e2 = ck.extract(json.loads(Path(r"checkpoints\run_20261208_205953.json").read_text(encoding="utf-8")))
        self.assertEqual(e1["id"], e2["id"])

    def test_skip_if_exists(self):
        # 同一结果写两次：第二次应跳过（返回 None），不覆盖已有条目
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            first = ck.write(r"checkpoints\run_20261208_205953.json", dest_dir=d)
            self.assertIsNotNone(first)
            second = ck.write(r"checkpoints\run_20261208_205953.json", dest_dir=d)
            self.assertIsNone(second)
            # 文件仍在且只有一条
            self.assertTrue(Path(first).exists())
            files = list(d.glob("ckpt-*.json"))
            self.assertEqual(len(files), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
