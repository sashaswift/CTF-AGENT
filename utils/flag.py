"""Flag 提取工具函数。

只认**已知前缀**（大小写不敏感）：

1. ``前缀 + 花括号``：``flag{...}``、``VMC{...}``、``ctf{...}`` 等；
2. ``前缀 + 方括号``：``vmc[...]``、``flag[...]``（部分平台/比赛用方括号）。

不再做"任意前缀 + 花括号"的泛化匹配——否则页面里的 ``Syc{...}``、``foo{bar}`` 这类
占位/提示文本会被误判成 flag（例如出题方署名 ``Syc{cat_cat_cat_cat}``）。
前缀可通过 ``set_flag_prefixes()`` 覆盖（对应配置 ``agent.flag_prefixes``），
平台有自定义前缀就加进去。
"""

from __future__ import annotations

import base64
import codecs
import re
from typing import Iterable, List

DEFAULT_PREFIXES = (
    "vmc", "flag", "ctf", "ctf2", "qwb", "nss", "hgame", "sctf", "n1ctf", "dasctf", "buu", "moectf", "geek",
)


def build_patterns(prefixes: Iterable[str] | None = None) -> List[re.Pattern]:
    """按已知前缀生成匹配规则（大小写不敏感）。

    花括号和方括号分开写，是为了**要求括号成对**：``vmc{a]`` 这种不合法写法
    不应该被当成 flag，否则会把页面里的碎片字符串也收进候选。
    """
    prefixes = tuple(prefixes) if prefixes else DEFAULT_PREFIXES
    alternatives = "|".join(re.escape(prefix) for prefix in prefixes if prefix)
    patterns: List[re.Pattern] = []
    if alternatives:
        # 前缀 + 花括号：vmc{...} / VMC{...}
        patterns.append(re.compile(
            rf"(?i)\b(?:{alternatives})\{{[^\s{{}}]{{1,200}}\}}"))
        # 前缀 + 方括号：vmc[...] / VMC[...]
        patterns.append(re.compile(
            rf"(?i)\b(?:{alternatives})\[[^\[\]\s]{{1,200}}\]"))
    return patterns


FLAG_PATTERNS: List[re.Pattern] = build_patterns()


def set_flag_prefixes(prefixes: Iterable[str] | None) -> None:
    """覆盖前缀列表；传空值则恢复默认。"""
    global FLAG_PATTERNS
    FLAG_PATTERNS = build_patterns(prefixes)


def extract_flags(text: str) -> List[str]:
    """从文本中提取 flag 候选。"""
    found: list[str] = []
    for pattern in FLAG_PATTERNS:
        for match in pattern.findall(text or ""):
            if match not in found:
                found.append(match)
    return found


# ── Natas 兼容 ────────────────────────────────────────────────────────────────
# OverTheWire Natas 的"通关口令"是下一关密码：形如 natas3:<32字符> 或独立 32 字符
# 纯 [A-Za-z0-9]，**无 flag{}/CTF{} 前缀**。只有描述显式含 natas/OverTheWire/通关口令
# 时才开启 natas_mode，否则不提取这类无前缀串，避免普通题误抓随机 32 字符。
# 只有描述显式点名 Natas/OverTheWire（natas<N>、natas 用户、OverTheWire、通关口令）才开
# natas_mode。通用 "下一关/level password" 会出现在所有 CTF 题的提示里，不能当 natas 信号，
# 否则普通题会被当成 natas 题、触发 natas 专属策略而误操作/中止。
NATAS_HINT_RE = re.compile(r"(?i)natas\d+\.natas|natas\d+|natas\s+[0-9]|overthewire|通关口令")
# Natas 口令是 32 位可打印 ASCII，可能含 `~`、`!` 等符号（如 natas16 的
# xM6xEErN3~sGJrDqBpMuqAvv65K7E3GB）。显式 `natas<N>:口令` 用宽字符集；
# 独立 32 字符串要排除 HTML 标签/实体里常见的 < > " ' & ; / = 等分隔符，
# 否则源码高亮页会被误抓成口令。
NATAS_PW_CHARS = r"[!-~]"
NATAS_STANDALONE_CHARS = r"A-Za-z0-9!?~%*+\-_.@^"
NATAS_PW_RE = re.compile(rf"(?i)natas\s*\d+\s*[:：]\s*({NATAS_PW_CHARS}{{32}})(?![!-~])")
NATAS_STANDALONE_RE = re.compile(
    rf"(?<![{NATAS_STANDALONE_CHARS}])[{NATAS_STANDALONE_CHARS}]{{32}}(?![{NATAS_STANDALONE_CHARS}])")
natas_mode = False
# Natas 已提供的"当前关口令"（来自题目描述）→ 提取下一关口令时跳过，避免把当前口令当答案。
natas_known: set[str] = set()


def _natas_password_like(pw: str) -> bool:
    """真实 natas 口令含大写+小写+数字（随机串）；纯 hex/encodedSecret（如 3d3d5163...）排除。
    仅用于"独立 32 字符"兜底；`natas<N>:<32字符>` 显式形式不受影响。"""
    return bool(re.search(r"[A-Z]", pw) and re.search(r"[a-z]", pw) and re.search(r"\d", pw))


def set_natas_mode(on: bool) -> None:
    """开启/关闭 Natas 口令提取模式（按题目描述决定，避免跨题污染）。"""
    global natas_mode
    natas_mode = bool(on)


def set_natas_known(pws: Iterable[str]) -> None:
    """设置"已知口令"排除集（仅来自题目描述提供的当前关口令）。"""
    global natas_known
    natas_known = set(str(p) for p in (pws or []))


def is_natas_challenge(description: str = "") -> bool:
    return bool(NATAS_HINT_RE.search(description or ""))


def collect_natas_passwords(text: str) -> List[str]:
    """返回文本里所有 Natas 口令（`natas<N>:<32字符>` 形式 + 独立 32 字符），供构建排除集。"""
    out: list[str] = []
    for m in NATAS_PW_RE.finditer(text or ""):
        pw = m.group(1)
        if pw and pw not in out:
            out.append(pw)
    for m in NATAS_STANDALONE_RE.finditer(text or ""):
        pw = m.group(0)
        if pw and pw not in out and _natas_password_like(pw):
            out.append(pw)
    return out


def extract_natas_passwords(text: str) -> List[str]:
    """Natas 下一关口令：排除已提供的当前口令（natas_known），只取新出现的。"""
    return [pw for pw in collect_natas_passwords(text) if pw not in natas_known]


def extract_flags_recursive(text: str) -> List[str]:
    """从文本提取 flag，并**自动解码文本中的 base64 片段**后再找一次。

    php://filter/convert.base64-encode/resource=xxx 会把源码/flag 编码成 base64 回显，
    弱模型常拿到 base64 却不去解码。这里框架层兜底：解码观察里的 base64 块再搜 flag。
    另：ROT13 也是 CTF 极常见的 flag 编码（synt{...}=flag{...}），一并尝试解码。
    若 natas_mode 开启（题目描述含 natas/通关口令），追加 Natas 口令。
    """
    flags = extract_flags(text)
    if natas_mode:
        flags += extract_natas_passwords(text)
    for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", text or ""):
        blob = m.group(0)
        try:
            decoded = base64.b64decode(blob).decode("utf-8", "replace")
        except Exception:
            continue
        if decoded:
            flags += extract_flags(decoded)
            if natas_mode:
                flags += extract_natas_passwords(decoded)
    # ROT13：synt{...} → flag{...}（小写/大写字母都试）
    lowered = (text or "").lower()
    if "synt{" in lowered or re.search(r"[a-z]{4,}\{[a-z0-9\-]{4,}\}", lowered):
        try:
            rot = codecs.decode(text or "", "rot13")
            flags += extract_flags(rot)
        except Exception:
            pass
    seen: set[str] = set()
    out: list[str] = []
    for f in flags:
        if f not in seen:
            seen.add(f)
            out.append(f)
    return out
