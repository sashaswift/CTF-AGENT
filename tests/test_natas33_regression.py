"""natas33 回归：PHAR 元数据对象注入 + php 构造 test.phar，触发执行 rce.php 读 natas34。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.natas import phar_object_injection_exec  # noqa: E402

PAGE = ('<form enctype="multipart/form-data" action="index.php" method="POST">'
        '<input type="hidden" name="filename">'
        'Upload Firmware Update:<br/><input name="uploadedfile" type="file" />'
        '<input type="submit" value="Upload File" /></form>')
SOURCE = ('<?php class Executor{ private $filename=""; private $signature="adeafbadbabec0dedabada55ba55d00d"; '
          'function __construct(){ $this->filename=$_POST["filename"]; move_uploaded_file($_FILES["uploadedfile"]["tmp_name"],'
          '"/natas33/upload/".$this->filename); } function __destruct(){ chdir("/natas33/upload/"); '
          'if(md5_file($this->filename)==$this->signature){ passthru("php ".$this->filename); } } } ?>')
DESC33 = ("这是一个授权 CTF Web 题，已知用户是natas33，password为"
          "kmIpGpPfpBF529wy1C8FGb9ZSO7fTlKL，请尝试找到下一关的口令")


class TestNatas33Phar(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas33", "kmIpGpPfpBF529wy1C8FGb9ZSO7fTlKL")
        self.addCleanup(clear_basic_auth)

    def _state(self, text=PAGE + SOURCE):
        return {"challenge": {"description": DESC33,
                              "url": "http://natas33.natas.labs.overthewire.org/"},
                "history": [{"step": 1, "action": "http_request", "observation": "ok",
                             "tool_result": {"ok": True, "output": text,
                                             "metadata": {"status": 200}}}],
                "flag_candidates": []}

    def test_phar_injection_fires_for_natas33(self):
        decision = phar_object_injection_exec(self._state())
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        self.assertEqual(decision["action_input"]["timeout"], 300)
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_PHAR_OBJECT_INJECTION_EXEC", code)
        self.assertIn("phar.readonly=false", code)
        self.assertIn("rce.php", code)
        self.assertIn("natas34", code)

    def test_not_fired_for_natas32(self):
        state = self._state()
        state["challenge"]["description"] = "已知用户是natas32，password为x"
        state["challenge"]["url"] = "http://natas32.natas.labs.overthewire.org/"
        self.assertIsNone(phar_object_injection_exec(state))


if __name__ == "__main__":
    unittest.main(verbosity=2)
