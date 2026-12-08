"""通用命令和 Python 执行工具。"""

from __future__ import annotations

import base64
from typing import Any

from pydantic import BaseModel, Field

from ctf_tool.base import CtfBaseTool, ToolResult
from utils.executor import BaseExecutor


class CommandArgs(BaseModel):
    """容器命令执行参数。"""

    command: str = Field(..., description="需要在 ctf-target 容器内执行的 shell 命令")
    timeout: int | None = Field(default=None, description="超时时间，单位秒；不传则使用默认值")


class ContainerCommandTool(CtfBaseTool):
    """在隔离容器中执行命令。"""

    name = "run_command"
    description = "在预配置 Docker 容器 ctf-target 内执行 shell 命令。适合 nc、curl、grep、cat 等通用操作。"
    args_schema = CommandArgs

    def __init__(self, executor: BaseExecutor):
        self.executor = executor

    def run(self, **kwargs: Any) -> ToolResult:
        args = self.args_schema(**kwargs)
        result = self.executor.run(args.command, timeout=args.timeout)
        return ToolResult(ok=result.exit_code == 0, output=result.output, error=result.error,
                          metadata={"exit_code": result.exit_code})


class PythonCodeArgs(BaseModel):
    """Python 代码执行参数。"""

    code: str = Field(..., description="需要执行的 Python 代码。代码将在容器内通过 python3 运行。")
    timeout: int | None = Field(default=None, description="超时时间，单位秒")


class PythonExecutionTool(CtfBaseTool):
    """在容器内执行 Python 代码。"""

    name = "run_python"
    description = "在 ctf-target 容器内执行短 Python 脚本，适合解码、爆破小搜索空间、处理附件。"
    args_schema = PythonCodeArgs

    def __init__(self, executor: BaseExecutor):
        self.executor = executor

    def run(self, **kwargs: Any) -> ToolResult:
        args = self.args_schema(**kwargs)
        # 通用前置校验：14B 常输出被截断/未闭合括号的代码（如 print(... 少一个 ')'）。
        # 先在本地 compile 捕获 SyntaxError，返回清晰提示，避免把坏代码送进容器白跑。
        try:
            compile(args.code, "<ctf-agent-python>", "exec")
        except SyntaxError as exc:
            return ToolResult(
                ok=False,
                output="",
                error=(
                    f"Python 语法错误，代码不完整（括号/引号可能未闭合或输出被截断）："
                    f"{exc.msg}（第 {exc.lineno} 行）。请先补全成可运行的完整代码，再重试。"
                ),
            )
        encoded = base64.b64encode(args.code.encode("utf-8")).decode("ascii")
        # 使用 base64 避免引号、换行和 EOF 冲突。
        # 注意：base64 字符集对 shell 是“安全字符”，shlex.quote 不会加引号，
        # 生成 b64decode(aW1wb3J0...) 会被 Python 当成标识符 —— 必须显式包引号。
        command = (
            "python3 - <<'PY'\n"
            "import base64\n"
            f"code = base64.b64decode('{encoded}').decode('utf-8')\n"
            "exec(compile(code, '<ctf-agent-python>', 'exec'))\n"
            "PY"
        )
        result = self.executor.run(command, timeout=args.timeout)
        err = result.error or ""
        # 兼容：模型常用 b64decode(x).decode() 撞二进制密文字节（UnicodeDecodeError）。
        # 保留 utf-8 输出（中文需要），只对"解码二进制撞 utf-8"给友好修复提示。
        if "UnicodeDecodeError" in err:
            err = (
                "解码 str 失败：不要用默认 utf-8 解码二进制/密文字节。"
                "改用 b.decode('latin-1')（保字节）或 b.decode('utf-8', errors='replace')，"
                "或先确认该字节序列是可读文本再解码。\n" + err[-600:]
            )
        return ToolResult(ok=result.exit_code == 0, output=result.output, error=err,
                          metadata={"exit_code": result.exit_code})
