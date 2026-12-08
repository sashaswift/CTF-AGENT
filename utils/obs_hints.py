"""通用"观察→下一步"分析器（引擎）+ 通用漂移/卡死检测。

设计原则：**引擎通用，规则按场景独立存放**。
- 本文件只提供加载/匹配/检测机制，不含任何场景规则；
- 场景规则放 `obs_rules/<namespace>.json`（如 obs_rules/natas.json），不与通用核心混淆；
- `analyze()` 命中规则返回提示文本（纯建议，不改决策结构）；`detect_stall()` 检测通用死路/漂移。
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Optional

RULES_DIR = Path(__file__).resolve().parents[1] / "obs_rules"


def _load_rules() -> list[Dict[str, Any]]:
    rules: list[Dict[str, Any]] = []
    if not RULES_DIR.exists():
        return rules
    for f in sorted(RULES_DIR.glob("*.json")):
        try:
            data = json.load(open(f, encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        ns = str(data.get("namespace", f.stem))
        for r in data.get("rules", []) or []:
            try:
                r["_ns"] = ns
                r["_re"] = re.compile(str(r["pattern"]), re.I)
                rules.append(r)
            except Exception:  # noqa: BLE001
                continue
    return rules


def analyze(observation: Optional[str], history: Optional[list] = None) -> Optional[str]:
    """匹配最新观察中的场景规则，返回"【观察提示】..."文本；未命中则 None。"""
    obs = str(observation or "")
    if not obs:
        return None
    for r in _load_rules():
        if r["_re"].search(obs):
            hint = str(r.get("hint") or "")
            if hint:
                return f"[观察分析] {r['_ns']}: {hint}"
    return None


def detect_stall(history: Optional[list] = None, repeat: int = 4) -> Optional[str]:
    """通用死路/漂移检测：同一动作连打 ≥N 次，或转向无关工具，返回提示文本；正常则 None。"""
    hist = [h for h in (history or []) if h.get("action") in ("http_request", "run_command")][-8:]
    if len(hist) >= repeat:
        sigs = []
        for h in hist[:repeat]:
            ai = h.get("action_input") or {}
            sigs.append(str(ai.get("url", "") or ai.get("command", "") or ""))
        if sigs and len(set(sigs)) == 1 and sigs[0]:
            return (f"你已在同一动作上重复 {repeat} 次（{sigs[0][:50]}），"
                    "回到上一步观察，按其提示的下一步执行，不要原地打转")
    unrelated = {"sqlmap_check", "bypass_lab", "nmap_scan", "john"}
    if any(h.get("action") in unrelated for h in (history or [])[-3:]):
        return "你在用无关工具（sqlmap/john/bypass），回到上一步观察按其提示的下一步执行"
    return None
