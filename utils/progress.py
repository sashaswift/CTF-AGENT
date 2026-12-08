"""通用进度/死路验证器（确定性，非逐题）。

`assess(history)` 判定最新几步是否"前进"还是"死路/停滞"：
- 前进：观察出现新内容（新资源/flag 线索/响应变化）；
- 死路：同一观察/404 连打 ≥N 次、或连续相同动作无进展。

引擎通用、不含任何场景规则；返回 (status, message)。
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

_ACT = ("http_request", "run_command")
_DECODE_RE = re.compile(
    r"base64|b64decode|fromhex|strrev|hex2bin|\[::-1\]|decode\(|\.decode", re.I)


def detect_decode_loop(history: Optional[List[Dict[str, Any]]] = None, n: int = 3) -> Optional[str]:
    """解码循环停滞检测：连续 ≥n 次 run_python/run_command 都在解码（base64/hex/strrev）。
    模型常把非解码题（如命令注入）当成解码题反复解码同一值。返回重定向提示；正常则 None。"""
    acts = [h for h in (history or []) if h.get("action") in ("run_python", "run_command")][-n:]
    if len(acts) < n:
        return None
    decode_acts = 0
    for h in acts:
        ai = h.get("action_input") or {}
        blob = f"{str(ai.get('code', ''))} {str(ai.get('command', ''))}"
        if _DECODE_RE.search(blob):
            decode_acts += 1
    if decode_acts >= n:
        return (f"你已连续 {n} 次在解码（base64/hex/strrev）但没有推进。"
                "若页面/源码确实要求解码（如 encodeSecret、XOR cookie），不要放弃解码，"
                "而是换一个假设：明文格式（紧凑 JSON/字段顺序）、密钥周期、编码顺序；"
                "只有确认页面与解码无关时，才回到真实入口按实际类型继续。")


def _obs_sig(item: Dict[str, Any]) -> str:
    """观察签名：取响应关键部分（长度+是否含常见哨兵），判是否重复。"""
    tr = item.get("tool_result")
    obs = str(tr.get("output") or "") if isinstance(tr, dict) else str(item.get("observation") or "")
    if not obs:
        return ""
    # 用长度 + 是否含 404/Unauthorized/Not Found 作签名
    marker = ""
    for kw in ("404", "Not Found", "Unauthorized", "401"):
        if kw in obs[:300]:
            marker = kw
            break
    return f"{len(obs)}_{marker}"


def assess(history: Optional[List[Dict[str, Any]]] = None, repeat: int = 4) -> Tuple[str, Optional[str]]:
    """返回 ('continue', None) 或 ('stall', message)。"""
    hist = [h for h in (history or []) if h.get("action") in _ACT][-repeat:]
    if len(hist) < repeat:
        return "continue", None
    sigs = [_obs_sig(h) for h in hist]
    # 同一观察（相同长度+哨兵）连打 → 死路
    if len(sigs) == repeat and len(set(sigs)) == 1 and sigs[0]:
        return ("stall", "观察多步无变化（死路）：回到上一步观察，按其提示的下一步执行，不要原地打转")
    # 404/Unauthorized 连打 ≥repeat
    bad = [s for s in sigs if "404" in s or "Unauthorized" in s or "401" in s]
    if len(bad) >= repeat - 1:
        return ("stall", "连续请求无效/未授权（404/401）：换真实入口或按上一步观察提示的下一步，不要继续打同一无效路径")
    return "continue", None
