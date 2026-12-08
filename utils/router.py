"""题型路由：把题目描述/附件/观察映射到 "题型 → 技能 → 起手式"。

设计动机（对照主流 CTF agent 的做法）：
- NYU CTF Bench / EnIGMA 这类工作表明，CTF agent 的瓶颈常常不是"会不会用工具"，
  而是**在错误的题型假设上耗掉步数**；
- 因此这里用确定性规则先做一次分流（不消耗 LLM 调用），把题型、建议技能和
  知识库起手式直接喂给决策模型，减少"先侦察 10 步再想清楚要考什么"。

路由只输出"建议"，不限制模型；但它会在提示词里明确写出来，让模型优先按 playbook 走。
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional

# (分类, 关键词/正则, 建议技能)。顺序即优先级：更具体的放前面。
_RULES: List[Dict[str, Any]] = [
    {
        "category": "web-sql",
        "skill": "sql-injection",
        "patterns": [r"sql", r"注入", r"injection", r"union\s+select", r"数据库", r"登录", r"login",
                     r"admin", r"password", r"查询", r"waf"],
    },
    {
        "category": "web-file-inclusion",
        "skill": "file-inclusion",
        "patterns": [r"文件包含", r"include", r"php://", r"file\s*=", r"lfi", r"rfi", r"伪协议"],
    },
    {
        "category": "web-upload",
        "skill": "file-upload",
        "patterns": [r"上传", r"upload", r"附件上传", r"webshell"],
    },
    {
        "category": "web-deserialization",
        "skill": "deserialization",
        "patterns": [r"反序列化", r"unserialize", r"serialize", r"pickle", r"pop\s*链", r"__wakeup"],
    },
    {
        "category": "web-command-injection",
        "skill": "command-template-injection",
        "patterns": [r"命令注入", r"command\s*injection", r"rce", r"ssti", r"模板注入", r"ping", r"exec"],
    },
    {
        "category": "web-ssrf",
        "skill": "ssrf",
        "patterns": [r"ssrf", r"请求伪造", r"url\s*=", r"内网", r"169\.254"],
    },
    {
        "category": "web-xss",
        "skill": "xss",
        "patterns": [r"xss", r"跨站", r"<script", r"反射型", r"存储型"],
    },
    {
        "category": "web-auth",
        "skill": "auth-session",
        "patterns": [r"越权", r"jwt", r"session", r"cookie", r"身份", r"权限", r"验证码"],
    },
    {
        "category": "pwn",
        "skill": "pwn-binary-basic",
        "patterns": [r"\bpwn\b", r"溢出", r"ret2", r"栈", r"heap", r"uaf", r"canary", r"libc", r"elf\s*64"],
    },
    {
        "category": "reverse",
        "skill": "reverse-static-basic",
        "patterns": [r"逆向", r"reverse", r"反编译", r"\.apk\b", r"\.exe\b", r"jadx", r"ida", r"upx"],
    },
    {
        "category": "crypto",
        "skill": "crypto-rsa-basic",
        "patterns": [r"rsa", r"aes", r"des\b", r"密码学", r"crypto", r"公钥", r"私钥", r"大数分解",
                     r"e\s*=\s*\d+", r"n\s*=\s*\d{6,}", r"古典密码", r"维吉尼亚", r"凯撒"],
    },
    {
        "category": "misc",
        "skill": "misc-forensics-basic",
        "patterns": [r"隐写", r"stego", r"pcap", r"流量", r"取证", r"forensic", r"压缩包", r"二维码",
                     r"音频", r"图片", r"misc", r"杂项", r"日志"],
    },
]

_EXT_HINTS = {
    ".pcap": "misc", ".pcapng": "misc", ".jpg": "misc", ".png": "misc", ".gif": "misc",
    ".wav": "misc", ".mp3": "misc", ".zip": "misc", ".rar": "misc", ".7z": "misc", ".tar": "misc",
    ".py": "crypto", ".sage": "crypto", ".pem": "crypto",
    ".apk": "reverse", ".exe": "reverse", ".elf": "pwn", ".so": "pwn",
}

# 仅用于"观察反馈"：例如运行 file 后看到 ELF 就知道是 pwn。
# 每项 (pattern, category, reason, weight=1)。weight 用于压过次要线索：
# 源码高亮页(highlight_file/source.php)只是"暴露源码"线索，真正决定题型的是 whitelist+include 这类强信号。
_OBS_HINTS = [
    (r"elf\s*64-bit", "pwn", "观察显示是 ELF 二进制", 2),
    (r"elf\s*32-bit", "pwn", "观察显示是 ELF 二进制", 2),
    # Cookie 用固定密钥 XOR（natas11 一类）：这是 web-auth 的强信号，
    # 权重需压过描述里单独的 "password"（否则会被判成 SQL 登录题）。
    (r"cookies?\s+(?:are\s+)?protected\s+with\s+xor|xor_encrypt\s*\(", "web-auth",
     "响应显示 Cookie 使用 XOR 加密", 6),
    # 上传表单是比 "password" 更具体的题型信号（natas12 页面只有上传表单）。
    (r"enctype=[\"']?multipart/form-data|type=[\"']file[\"']|name=[\"']?uploadedfile|"
     r"choose a .{0,30}to upload", "web-upload", "响应含文件上传表单", 4),
    (r"unserialize\s*\(|__destruct|__wakeup|serialize\s*\(", "web-deserialization",
     "观察含序列化/魔术方法线索", 2),
    (r"highlight_file|show_source", "web-source-disclosure", "页面直接回显源码", 1),
    (r"<!--[^>]*\.php\s*-->|source\.php|hint\.php|\.phps\b|\.php\.[a-z]+", "web-source-disclosure",
     "HTML 注释/备份暴露源码文件", 1),
    (r"whitelist\s*=\s*\[|\$_REQUEST\['file'\]|include\s+\$_REQUEST|\bfile\s*=\s*[^&\s]+\.php", "web-file-inclusion",
     "观察含文件包含/白名单/include 线索", 2),
    (r"sql", "web-sql", "观察含 SQL 线索", 1),
    (r"apk", "reverse", "观察显示是 APK", 1),
    (r"pcap", "misc", "观察显示是流量包", 1),
]


def _text_of(challenge: Optional[Dict[str, Any]]) -> str:
    challenge = challenge or {}
    parts = [str(challenge.get(key) or "") for key in ("description", "url", "file", "notes")]
    return " ".join(parts)


# 决定性路由线索：含这些的观察（如源码）必须参与路由，即使是很早的步骤。
_ROUTING_SOURCE_RE = re.compile(
    r"(?i)\<\?php|highlight_file|show_source|include\s+|whitelist\s*=|\$_REQUEST|\$_GET|\$_POST|\$_FILES|"
    r"php://|unserialize|__wakeup|__destruct|serialize\s*\(")


def _recent_observations(history: Optional[Iterable[Dict[str, Any]]], limit: int = 3) -> str:
    """聚合目标正文用于路由。

    关键：read_skill / search_knowledge / bypass_lab 等返回的是**知识库文本**（含
    “命令注入”“xss”“cookie”等字样），若喂给路由会把登录 SQL 题误判成命令注入/XSS。
    只采用 http_request / run_command（真正抓取目标响应）的观察。

    且**不只取最近几步**：决定性证据（如 step 2 就返回的 source.php，含 whitelist/include）
    往往很早出现，若只留尾部窗口会丢失——导致白名单文件包含被判成命令注入。
    因此：含源码/关键线索的观察全部保留，再补最近若干普通观察。
    """
    if not history:
        return ""
    local_tools = {
        "read_skill", "search_knowledge", "record_knowledge", "bypass_lab",
        "dirsearch_scan", "sqlmap_check", "strings_search", "file_inspect",
        "run_python", "submit_flag",
    }
    decisive: List[str] = []
    others: List[str] = []
    for item in history:
        if item.get("action") in local_tools:
            continue
        output = (item.get("tool_result") or {}).get("output")
        text = str(output) if output else str(item.get("observation") or "")
        if not text:
            continue
        # 高亮源码页带 <span> 标签非常冗长，且会把 "whitelist<...> = [" 拆开。
        # 先剥标签再截（否则 include 等在源码末尾会被截掉）。
        # 但**保留 href/action/src 属性值**——它们常是关键入口线索（?file=flag.php、action="check.php"），
        # 直接删标签会把它们一并删掉导致路由判 unknown。
        stripped = re.sub(r"<[^>]*?(?:href|action|src)\s*=\s*[\"']([^\"']+)[\"'][^>]*>", r" \1 ", text, flags=re.IGNORECASE)
        stripped = re.sub(r"<[^>]+>", " ", stripped)
        stripped = (stripped.replace("&nbsp;", " ").replace("&lt;", "<").replace("&gt;", ">")
                    .replace("&quot;", '"').replace("&amp;", "&"))
        snippet = re.sub(r"\s+", " ", stripped)[:3000]
        if _ROUTING_SOURCE_RE.search(snippet):
            decisive.append(snippet)
        else:
            others.append(snippet)
    chosen = decisive + others[-limit:]
    return " ".join(chosen)[:9000]


def classify(challenge: Optional[Dict[str, Any]] = None,
             history: Optional[Iterable[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """返回题型建议。

    结构：``{"category", "skill", "confidence", "evidence"}``，永远可安全使用
    （没有命中时 category=unknown、skill=None）。
    """
    text = _text_of(challenge)
    lowered = text.lower()
    observations = _recent_observations(history).lower()
    evidence: List[str] = []
    scores: Dict[str, int] = {}
    first_skill: Dict[str, str] = {}

    for rule in _RULES:
        hits_challenge = [pattern for pattern in rule["patterns"]
                          if re.search(pattern, lowered, flags=re.IGNORECASE)]
        hits_observation = [pattern for pattern in rule["patterns"]
                            if re.search(pattern, observations, flags=re.IGNORECASE)]
        if not hits_challenge and not hits_observation:
            continue
        # 题目描述里的命中权重更高；观察命中只作为佐证。
        scores[rule["category"]] = 2 * len(hits_challenge) + len(hits_observation)
        first_skill[rule["category"]] = rule["skill"]
        if hits_challenge:
            evidence.append(f"题目描述命中 {rule['category']}: {', '.join(hits_challenge[:3])}")
        elif hits_observation:
            evidence.append(f"响应线索命中 {rule['category']}: {', '.join(hits_observation[:2])}")

    # 附件扩展名加权
    file_hint = str((challenge or {}).get("file") or "").lower()
    for extension, category in _EXT_HINTS.items():
        if file_hint.endswith(extension):
            scores[category] = scores.get(category, 0) + 2
            evidence.append(f"附件类型 {extension} → {category}")

    # 强观察信号（例如 file 输出 ELF）额外加权
    for pattern, category, reason, weight in _OBS_HINTS:
        if re.search(pattern, observations, flags=re.IGNORECASE):
            scores[category] = scores.get(category, 0) + weight
            evidence.append(reason)

    if not scores:
        return {"category": "unknown", "skill": None, "confidence": 0.0,
                "evidence": ["题目信息不足以判定题型，先做一次最小侦察"]}

    category = max(scores, key=lambda key: (scores[key], -list(scores).index(key)))
    total = sum(scores.values()) or 1
    confidence = round(min(0.95, 0.4 + 0.2 * scores[category]), 2)
    skill = first_skill.get(category)
    if skill is None:  # 仅由扩展名/观察判定出来时，回查规则表拿技能
        for rule in _RULES:
            if rule["category"] == category:
                skill = rule["skill"]
                break
    return {"category": category, "skill": skill, "confidence": confidence,
            "evidence": evidence[:4], "competing": [k for k in scores if k != category][:2],
            "weight": round(scores[category] / total, 2)}


def render_route(route: Optional[Dict[str, Any]]) -> str:
    """把路由结果渲染成提示词片段。"""
    if not route or route.get("category") in (None, "unknown"):
        return "题型：未判定（先做最小侦察：入口、方法、响应差异）。"
    lines = [f"题型判定：{route['category']}（置信度 {route.get('confidence')}）"]
    if route.get("skill"):
        lines.append(f"建议技能：{route['skill']}（先用 read_skill 加载它）")
    for item in route.get("evidence") or []:
        lines.append(f"  - 依据：{item}")
    if route.get("competing"):
        lines.append(f"  - 次要可能：{', '.join(route['competing'])}")
    return "\n".join(lines)
