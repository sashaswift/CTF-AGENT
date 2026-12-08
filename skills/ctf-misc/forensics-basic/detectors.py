"""misc/forensics 分析器：zip 压缩包附件 → 给出确定性的"解压+读文件"动作。

方案 A 的 misc 扩展：当附件/观察里出现 .zip 时，产出可被框架强制执行的
``run_command``（解压所有 zip 并 cat 其中文本文件）。只针对 .zip，不影响其它题。
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

ZIP_RE = re.compile(r"\.zip\b|zip archive|Zip archive|application/zip|压缩包")


def _text(it: Dict[str, Any]) -> str:
    tr = it.get("tool_result")
    out = str(tr.get("output") or "") if isinstance(tr, dict) else str(it.get("observation") or "")
    return out or str(it.get("observation") or "")


def _unzip_command() -> str:
    return (
        "cd /work/attachments && for z in *.zip; do unzip -o \"$z\" -d \"_uz_$z\"; done; "
        "echo '==== FILES ===='; find /work/attachments -type f ! -name '*.zip' | head -80; "
        "echo '==== CONTENT ===='; find /work/attachments -type f ! -name '*.zip' ! -path '*_uz_*/*.zip' "
        "-exec sh -c 'echo \"== $1\"; cat \"$1\" 2>/dev/null | head -300' sh {} \\; 2>/dev/null"
    )


def analyze(history: List[Dict[str, Any]], facts: Dict[str, Any]) -> List[Dict[str, Any]]:
    # 从 history 观察/参数里找 .zip 证据
    found = False
    for it in history or []:
        ai = it.get("action_input") or {}
        for val in ai.values():
            if isinstance(val, str) and re.search(r"\.zip\b", val, re.I):
                found = True
                break
        if found:
            break
        if ZIP_RE.search(_text(it)):
            found = True
            break
    if not found:
        return []
    return [{
        "id": "misc-zip-extract",
        "text": "[附件] 检测到 zip 压缩包附件：请 unzip 解压，读取其中文本文件（可能 ROT13/base64 编码）找 flag，再包上 flag{} 提交。",
        "data": {"exec": {"action": "run_command", "command": _unzip_command()}},
    }]
