"""跨运行的历史尝试加载。

用途：``--resume`` 继续上一次失败的运行，或者对同一靶场新开一轮时，把此前运行里
"已经试过且响应没变"的动作带进来，让 Agent 直接避开这些组合，而不是重新踩一遍。

只读取 ``checkpoints/*.json``，不联网、不执行任何工具。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from utils.facts import action_signature, short_input

SKIP_ACTIONS = {"read_skill", "search_knowledge", "record_knowledge", "bypass_lab"}


def load_prior_attempts(
    checkpoint_dir: str | Path,
    challenge_url: str = "",
    exclude: Optional[str | Path] = None,
    limit_runs: int = 3,
    max_attempts: int = 60,
) -> Dict[str, Any]:
    """加载同一靶场此前运行的尝试记录。

    - ``challenge_url`` 非空时只取相同 URL 的运行（避免把别的题的经验带进来）；
    - ``exclude`` 排除当前正在恢复的存档，它的历史已经在 state 里；
    - 无 ``body_sha256`` 的步骤（本地命令）不做穷尽判定，只保留输入文本用于提示。
    """
    result: Dict[str, Any] = {"runs": [], "attempts": [], "count": 0}
    root = Path(checkpoint_dir)
    if limit_runs <= 0 or not root.is_dir():
        return result

    try:
        exclude_path = Path(exclude).resolve() if exclude else None
    except OSError:
        exclude_path = None

    try:
        files = sorted(root.glob("*.json"), key=lambda path: path.stat().st_mtime, reverse=True)
    except OSError:
        return result

    seen: set = set()
    for path in files:
        if len(result["runs"]) >= limit_runs:
            break
        try:
            if exclude_path is not None and path.resolve() == exclude_path:
                continue
        except OSError:
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        challenge = data.get("challenge") if isinstance(data.get("challenge"), dict) else {}
        if challenge_url and str(challenge.get("url") or "") != challenge_url:
            continue
        history = [item for item in (data.get("history") or []) if isinstance(item, dict)]
        if not history:
            continue

        result["runs"].append({
            "run": path.name,
            "steps": len(history),
            "finished": bool(data.get("finished")),
            "final_answer": str(data.get("final_answer") or "")[:120],
        })

        for item in history:
            if item.get("observation") is None:
                continue
            action = str(item.get("action") or "")
            if action in SKIP_ACTIONS:
                continue
            args = item.get("action_input") if isinstance(item.get("action_input"), dict) else {}
            signature = action_signature(action, args)
            if signature in seen:
                continue
            seen.add(signature)

            metadata = (item.get("tool_result") or {}).get("metadata") or {}
            body_sha = metadata.get("body_sha256")
            result["attempts"].append({
                "run": path.name,
                "step": item.get("step"),
                "action": action,
                "input": short_input(args),
                "sig": (f"{str(body_sha)[:12]}/{metadata.get('status')}/{metadata.get('body_bytes_read')}"
                        if body_sha else None),
                "signature": signature,
            })
            if len(result["attempts"]) >= max_attempts:
                break

    result["count"] = len(result["attempts"])
    return result
