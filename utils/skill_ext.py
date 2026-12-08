"""技能自带的"分析器"加载器（通用机制）。

约定：技能目录可以选择性提供 ``detectors.py``，暴露::

    def analyze(history: list[dict], facts: dict) -> list[dict | str]:
        ...

返回的每条结果可以是字符串，或 ``{"id": ..., "text": ..., "data": {...}}``。
``text`` 会被渲染进提示词的"事实板"部分，``data`` 会合并进 ``facts["skill_notes"]["data"]``。

这样，**题型专属的推断（例如"哪个引号可以闭合"）属于技能**，而 ``utils/facts.py``
保持通用：它只收集响应指纹/基线/停滞等客观数据，并渲染技能给出的结论。

加载是惰性且按需的：只有当前路由/已加载技能列出的技能才会被导入，避免无关技能
影响运行；单个分析器异常只记录日志，不影响主流程。
"""

from __future__ import annotations

import importlib.util
import logging
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

LOGGER = logging.getLogger(__name__)

SKILL_ROOT = Path(__file__).resolve().parents[1] / "skills"
_MODULE_CACHE: Dict[str, Optional[Any]] = {}


def _skill_dirs() -> Dict[str, Path]:
    """技能名 -> 目录（技能名取 front-matter 的 name，缺失则用目录名）。"""
    mapping: Dict[str, Path] = {}
    for path in sorted(SKILL_ROOT.glob("*/*/SKILL.md")):
        name = ""
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("name:"):
                name = line[len("name:"):].strip()
                break
        mapping[name or path.parent.name] = path.parent
    return mapping


def _load_module(name: str, directory: Path) -> Optional[Any]:
    if name in _MODULE_CACHE:
        return _MODULE_CACHE[name]
    file = directory / "detectors.py"
    if not file.exists():
        _MODULE_CACHE[name] = None
        return None
    try:
        spec = importlib.util.spec_from_file_location(f"ctf_skill_{name.replace('-', '_')}", file)
        if spec is None or spec.loader is None:
            _MODULE_CACHE[name] = None
            return None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _MODULE_CACHE[name] = module
        return module
    except Exception:  # noqa: BLE001 - 分析器坏了不能拖垮主流程
        LOGGER.warning("技能分析器加载失败: %s", file, exc_info=True)
        _MODULE_CACHE[name] = None
        return None


def available_detectors() -> List[str]:
    """列出带分析器的技能（调试/文档用）。"""
    return sorted(name for name, directory in _skill_dirs().items()
                  if (directory / "detectors.py").exists())


def run_detectors(history: Iterable[Dict[str, Any]], facts: Dict[str, Any],
                  skills: Iterable[str], max_notes: int = 6) -> Dict[str, Any]:
    """依次运行指定技能的分析器，返回 ``{"notes": [...], "data": {...}}``。"""
    notes: List[str] = []
    data: Dict[str, Any] = {}
    directories = _skill_dirs()
    for name in dict.fromkeys(skill for skill in (skills or []) if skill):
        directory = directories.get(name)
        if directory is None:
            continue
        module = _load_module(name, directory)
        if module is None or not hasattr(module, "analyze"):
            continue
        try:
            results = module.analyze(list(history or []), dict(facts or {})) or []
        except Exception:  # noqa: BLE001
            LOGGER.warning("技能分析器执行失败: %s", name, exc_info=True)
            continue
        for item in results:
            if isinstance(item, str):
                text, extra = item, {}
            elif isinstance(item, dict):
                text, extra = str(item.get("text") or ""), item.get("data") or {}
            else:
                continue
            text = text.strip()
            if text and text not in notes:
                notes.append(text)
                if isinstance(extra, dict) and extra:
                    data.update(extra)
    return {"notes": notes[:max_notes], "data": data}
