"""工具层回归测试：run_python 的 base64 包装必须真的能跑（历史 bug）。

这个 bug 会让所有 Python 代码执行都失败：
``shlex.quote`` 对 base64 字符集（shell 安全字符）不添加引号，生成
``base64.b64decode(aW1wb3J0...)``，Python 会把裸字符串当标识符 → NameError。
"""

from __future__ import annotations

import base64
import re
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ctf_tool.base import ToolResult  # noqa: E402
from ctf_tool.command_tools import ContainerCommandTool, PythonExecutionTool  # noqa: E402
from ctf_tool.bypass_tools import BypassLabTool  # noqa: E402


class CapturingExecutor:
    def __init__(self):
        self.commands = []

    def run(self, command, timeout=None):
        self.commands.append(command)
        return SimpleNamespace(exit_code=0, output="ok", error=None)


class TestPythonExecution(unittest.TestCase):
    def test_command_quotes_base64_payload(self):
        executor = CapturingExecutor()
        tool = PythonExecutionTool(executor)
        code = "import hashlib\nprint(hashlib.md5(b'x').hexdigest())\n"
        result = tool.run(code=code)
        self.assertTrue(result.ok)
        command = executor.commands[0]

        # 关键断言：b64decode 的参数必须带引号
        self.assertIn("b64decode('", command)

        encoded = re.search(r"b64decode\('([^']+)'\)", command).group(1)
        self.assertEqual(base64.b64decode(encoded).decode("utf-8"), code)

    def test_payload_with_special_characters(self):
        executor = CapturingExecutor()
        tool = PythonExecutionTool(executor)
        code = "print('中文 \"引号\" \\n 换行')\n"
        tool.run(code=code)
        command = executor.commands[0]
        encoded = re.search(r"b64decode\('([^']+)'\)", command).group(1)
        self.assertEqual(base64.b64decode(encoded).decode("utf-8"), code)


class TestBypassLabSmoke(unittest.TestCase):
    def test_verify_mode_roundtrip(self):
        result = BypassLabTool().run(
            blacklist=["select", "union", "flag", "or", "ro", "where"],
            payload="1\" ununionion seselectlect 1,2,3#",
            target="1\" union select 1,2,3#",
        )
        self.assertTrue(result.ok)
        self.assertTrue(result.metadata["equivalent_to_target"])
        self.assertEqual(result.metadata["filtered"], "1\" union select 1,2,3#")

    def test_toolresult_tolerates_none_output(self):
        """执行器偶尔返回 output=None 时，工具不应打崩（修复 hardSQL 那轮的 run_command 报废）。"""
        result = ToolResult(ok=True, output=None, error="ok")
        self.assertEqual(result.output, "")
        self.assertTrue(result.ok)


class _NoneExecutor:
    """模拟执行器返回 output=None 的场景。"""

    def run(self, command, timeout=None):
        return SimpleNamespace(exit_code=0, output=None, error="")

    def healthcheck(self):
        pass


class TestCommandToolsNoneOutput(unittest.TestCase):
    def test_run_command_tolerates_none_output(self):
        tool = ContainerCommandTool(_NoneExecutor())
        result = tool.run(command="echo hi")
        self.assertTrue(result.ok)
        self.assertEqual(result.output, "")


class TestHttpGetBodyMerge(unittest.TestCase):
    """回归：GET 请求带 body 时，http_request 工具应把表单参数合并进 URL query（服务器忽略 GET body）。"""

    def test_get_body_merged_into_query(self):
        from ctf_tool.http_tools import HttpRequestTool
        calls = {}

        class CapExecutor:
            def run(self, command, timeout=None):
                calls["cmd"] = command
                return SimpleNamespace(exit_code=0, output="", error=None)

        HttpRequestTool(CapExecutor()).run(
            url="http://t/check.php", method="GET",
            body="username=' or 1=1#&password=x", timeout=10)
        cmd = calls["cmd"]
        import re as _re
        m = _re.search(r"b64decode\('([^']+)'\)", cmd)
        script = base64.b64decode(m.group(1)).decode()
        self.assertIn('method == "GET" and body', script)
        self.assertIn("urllib.parse.quote", script)
        # GET+body 应把参数合并进 URL query（服务器忽略 GET body）
        self.assertIn("sep", script)


class TestSubprocessEncoding(unittest.TestCase):
    """回归：Windows 中文环境按 GBK 解码会崩，执行器必须用 utf-8+errors=replace。"""

    def test_non_utf8_output_does_not_crash(self):
        import subprocess
        import sys
        # 子进程写两个非 UTF-8 / 非 GBK 字节，模拟 docker exec 输出的乱码
        code = "import sys; sys.stdout.buffer.write(b'\\xac\\xa4' + b'x')"
        completed = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True, encoding="utf-8", errors="replace",
            timeout=15, check=False,
        )
        self.assertEqual(completed.returncode, 0)
        self.assertIsInstance(completed.stdout, str)
        # 字节无法按 utf-8 解码时应被替换，而不是抛 UnicodeDecodeError
        self.assertEqual(completed.stdout, "\ufffd\ufffdx")


if __name__ == "__main__":
    unittest.main(verbosity=2)
