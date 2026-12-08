"""checkpoint_knowledge：把已成功的 checkpoint 凝练成“题型手法”知识条目（仅新增，不干涉其它模块）。

用法：
    python -c "import utils.checkpoint_knowledge as ck; \
        p = ck.write(r'checkpoints/run_xxxx.json'); print(p)"

原则：
- 只记录“这种题怎么解”的手法，**不写具体 flag / 靶机 URL / 用户名密码**；
- 触发器、标题、lesson、playbook 都会清洗掉 32 位哈希、flag{}/CTF{}、主机名/URL；
- 只向 knowledge/curated/ 新增文件，不改 agent/工具/其它条目。
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
CURATED_DIR = ROOT / "knowledge" / "curated"

_ABORT_MARKERS = [
    "达到最大步数限制", "决策失败", "用尽 2 次纠正重试",
    "目标连续 3 次返回 401", "反复决策被拒", "硬失败重试",
]

# (关键字, 标题, skill, [通用触发器], [通用 playbook 片段])
_TECHNIQUES = [
    ("union", "SQL UNION 注入：枚举列数 -> information_schema 枚举表/列 -> dump 拿 flag",
     "sql-injection", ["union select", "information_schema", "login"], [
         "先用不同列数的 `union select 常量...` 探测列数与回显位（报错/成功页区分）",
         "用 `information_schema.tables` / `.columns` 枚举表名/列名，再 union 回显 dump 数据",
         "在回显里找 flag；口令哈希可先确认格式（Raw-MD5 等）再破解",
     ]),
    ("information_schema", "SQL 注入枚举 information_schema：查表/列后 dump",
     "sql-injection", ["information_schema", "union"], [
         "先确认注入点与回显列，再枚举 information_schema 表/列并 dump",
     ]),
    ("SLEEP", "SQL 时间盲注：IF(...,SLEEP,..) 二分提取", "sql-injection",
     ["sleep", "blind", "username"], [
         "无回显时用 `IF(cond,SLEEP(n),0)` 测延迟当 oracle，二进制/二分逐位提取",
     ]),
    ("blind", "SQL 布尔/时间盲注：oracle 逐位二分", "sql-injection",
     ["exists", "blind", "sleep"], [
         "只有 1 bit 反馈（存在/不存在、延迟）时，用二分/布尔 oracle 逐位提取",
     ]),
    ("phar", "PHAR 元数据反序列化对象注入（配合上传/文件操作）", "deserialization-injection",
     ["phar", "md5_file", "upload"], [
         "用 php 构造 phar 的 metadata 为目标类对象，借 phar:// 路径的文件操作触发反序列化",
     ]),
    ("deserializ", "反序列化/对象注入：注入可写任意文件/执行的方法", "deserialization-injection",
     ["unserialize", "cookie"], [
         "对用户可控的反序列化点注入目标类对象（私有属性带类名前缀），用 __destruct/__wakeup 达成写文件或 RCE",
     ]),
    ("upload", "文件上传绕过（扩展名/魔数）并 RCE", "file-upload-bypass",
     ["upload", "move_uploaded_file", "filename"], [
         "若校验只认图片魔数，用 GIF/PNG/JPEG 魔数 + 木马内容通过；用 POST filename 控制保存扩展名",
         "上传后可执行文件再访问拿 flag / 读目标文件",
     ]),
    ("command", "命令注入 / RCE：拼接进 shell/系统调用", "command-injection",
     ["command", "exec", "system", "needle"], [
         "识别注入点后，用分隔符/管道构造命令读目标文件（注意过滤字符的绕过）",
     ]),
    ("LFI", "本地文件包含 / 日志投毒 / phar 触发", "file-inclusion",
     ["include", "lang", "file="], [
         "可控 include 时做目录穿越读文件，或把用户输入写进日志/上传再包含执行",
     ]),
    ("ssrf", "SSRF：可控 URL 拉取内网/本地文件", "ssrf",
     ["url", "fetch", "curl"], [
         "可控 URL 参数可请求本地/内网资源（file://、内网地址）",
     ]),
    ("jwt", "JWT 伪造/弱密钥/算法混淆", "jwt-bypass",
     ["jwt", "token"], [
         "先解 JWT 看算法与载荷，再试弱密钥签名或 alg 混淆（none/HS256->RS256）",
     ]),
    ("hash", "哈希破解/撞库（john/hashcat）", "hash-cracking",
     ["md5", "hash", "john"], [
         "把泄露的哈希先用 john 确认格式再爆破；弱口令/字典优先",
     ]),
]

_FLAG_RE = re.compile(r"CTF\d*\s*\{[^}]{0,64}\}|flag\s*\{[^}]{0,64}\}|\b(?:[A-Fa-f0-9]{32}|[A-Za-z0-9]{32})\b")


def _is_success(checkpoint: Dict[str, Any]) -> bool:
    if checkpoint.get("flag_candidates"):
        return True
    final = str(checkpoint.get("final_answer") or "")
    return bool(final.strip()) and not any(m in final for m in _ABORT_MARKERS)


def _sanitize(text: str) -> str:
    # 只清掉显式 flag/口令哈希；playbook 本身是手写通用手法，不含具体靶机 URL
    return _FLAG_RE.sub("FLAG", text)


def _technique_from_thoughts(thoughts: str) -> tuple[str, str, List[str], List[str]]:
    low = thoughts.lower()
    for kw, title, skill, triggers, steps in _TECHNIQUES:
        if kw.lower() in low:
            return title, skill, triggers, steps
    return "通用 Web 漏洞：侦察入口 -> 找漏洞点 -> 利用读 flag", "web", ["login", "password"], [
        "先侦察首页/源码确定真实入口端点与字段，再对端点做基线对比（失败页状态/长度）",
    ]


def extract(checkpoint: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not _is_success(checkpoint):
        return None
    ch = checkpoint.get("challenge") or {}
    desc = str(ch.get("description") or "")
    route = checkpoint.get("route") or {}

    final = str(checkpoint.get("final_answer") or "")
    flags = checkpoint.get("flag_candidates") or []
    flag_str = str(flags[0] if flags else final).strip()

    thoughts = " ".join(str(h.get("thought") or "") for h in checkpoint.get("history") or [])
    title, skill, triggers, steps = _technique_from_thoughts(thoughts)
    category = str(route.get("category") or "web")

    # id 用 描述 + flag 一起哈希：同类型题目不同实例各自独立；已存在的同 id 结果不再重复写
    ident = "ckpt-" + skill.split("-")[0] + "-" + hashlib.sha1(
        (desc + "|" + flag_str).encode()).hexdigest()[:10]
    play = ["先做最小侦察：抓首页/完整源码，确定真实入口端点与字段（观察 form action、input name），再对端点做基线对比（失败页状态/长度）",
            "若首页正文在观察里被截断看不到表单/端点：用 run_command curl 把 HTML 存到 /tmp 再分段读取（file_inspect），或从 View source 链接定位真实端点（如 check.php）；不要反复重发同一 GET 首页"]
    play += steps
    play += ["在**一个 run_python 脚本**里串起注入/利用/dump 并打印 flag；不要在首页/无关目录上耗步数"]

    entry = {
        "id": ident,
        "category": category,
        "title": "[checkpoint] " + _sanitize(title),
        "tags": ["checkpoint", "web", skill],
        "triggers": ["(?i)" + re.escape(t) for t in triggers if t][:6],
        "skill": skill,
        "budget": 2,
        "playbook": [_sanitize(p) for p in play],
        "lesson": "从成功的 checkpoint 提炼的“题型手法”：" + _sanitize(title) + "；同类题目可直接参考。",
        "applicability": "由已成功 checkpoint 自动提炼，仅记录该题型的一般解法（不含具体靶机/flag）。",
        "status": "curated",
    }
    return entry


def write(checkpoint_path: str, dest_dir: Optional[Path] = None) -> Optional[Path]:
    dest = Path(dest_dir) if dest_dir else CURATED_DIR
    dest.mkdir(parents=True, exist_ok=True)
    checkpoint = json.loads(Path(checkpoint_path).read_text(encoding="utf-8"))
    entry = extract(checkpoint)
    if not entry:
        return None
    out = dest / (entry["id"] + ".json")
    if out.exists():
        return None  # 已存在则跳过，避免覆盖已有知识
    out.write_text(json.dumps(entry, ensure_ascii=False, indent=2), encoding="utf-8")
    return out


if __name__ == "__main__":
    import sys
    for p in sys.argv[1:]:
        print(write(p))
