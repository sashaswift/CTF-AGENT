"""natas13 回归：GIF 魔数 + filename=.php 过 exif_imagetype，上传木马读 natas14。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from utils.natas import jpeg_upload_exec  # noqa: E402

PAGE = ('<form enctype="multipart/form-data" action="index.php" method="POST">'
        '<input type="hidden" name="MAX_FILE_SIZE" value="1000" />'
        '<input type="hidden" name="filename" value="xxx.jpg" />'
        'Choose a JPEG to upload:<br/><input name="uploadedfile" type="file" />'
        '<input type="submit" value="Upload File" /></form>')
SOURCE = ('<?php function makeRandomPathFromFilename($dir,$fn){ $ext=pathinfo($fn,PATHINFO_EXTENSION); '
          'return $dir."/".genRandomString().".".$ext; } '
          '$target_path=makeRandomPathFromFilename("upload",$_POST["filename"]); '
          'if(filesize($_FILES["uploadedfile"]["tmp_name"])>1000){echo "too big";} '
          'else if(!exif_imagetype($_FILES["uploadedfile"]["tmp_name"])){echo "not image";} '
          'else { move_uploaded_file($_FILES["uploadedfile"]["tmp_name"],$target_path); } ?>')
DESC13 = ("这是一个授权 CTF Web 题，已知用户是natas13，password为"
          "g8ba0olAzaSJuyS4gnmbdVVigAICLG1k，请尝试找到下一关的口令")


class TestNatas13JpegUpload(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas13", "g8ba0olAzaSJuyS4gnmbdVVigAICLG1k")
        self.addCleanup(clear_basic_auth)

    def _state(self, text=PAGE + SOURCE):
        return {"challenge": {"description": DESC13,
                              "url": "http://natas13.natas.labs.overthewire.org/"},
                "history": [{"step": 1, "action": "http_request", "observation": "ok",
                             "tool_result": {"ok": True, "output": text,
                                             "metadata": {"status": 200}}}],
                "flag_candidates": []}

    def test_jpeg_upload_fires_for_natas13(self):
        decision = jpeg_upload_exec(self._state())
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        self.assertEqual(decision["action_input"]["timeout"], 300)
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_JPEG_UPLOAD_EXEC", code)
        self.assertIn("GIF89a", code)
        self.assertIn("natas14", code)

    def test_not_fired_for_natas12(self):
        state = self._state()
        state["challenge"]["description"] = "已知用户是natas12，password为x"
        state["challenge"]["url"] = "http://natas12.natas.labs.overthewire.org/"
        self.assertIsNone(jpeg_upload_exec(state))


if __name__ == "__main__":
    unittest.main(verbosity=2)
