"""Local, evidence-linked CTF case library. Candidates never auto-promote."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def redact(text: str) -> str:
    """Best-effort masking; exports still require review for task-specific secrets."""
    text = re.sub(r"(?i)(?:flag|ctf)\{[^}]*\}", "[FLAG]", text)
    text = re.sub(r"https?://[^\s\"'<>]+", "[URL]", text)
    text = re.sub(r"(?im)\b(cookie|authorization|api[_-]?key|password|token)\s*[:=]\s*[^\r\n,;]+",
                  r"\1=[REDACTED]", text)
    return text


def terms(text: str) -> set[str]:
    text = text.lower()
    words = set(re.findall(r"[a-z0-9_]{2,}", text))
    for phrase in re.findall(r"[\u4e00-\u9fff]+", text):
        words.update(phrase[i:i + 2] for i in range(len(phrase) - 1))
    return words


_NATAS_LEVEL_RE = re.compile(r"natas(\d+)", re.IGNORECASE)
_NATAS_URL_LEVEL_RE = re.compile(r"https?://natas(\d+)\.", re.IGNORECASE)


def _levels(text: str) -> set[int]:
    """当前文本涉及的关卡号。

    优先用 URL 主机（``http://natas14.…``）判定：页面正文里经常出现
    “The password for natas15 is …”，若把它也算进来，natas15 的专用条目
    会泄漏到 natas14。没有 URL 时才退回所有 ``natas<N>`` 字样。
    """
    host_levels = {int(match.group(1)) for match in _NATAS_URL_LEVEL_RE.finditer(text or "")}
    if host_levels:
        return host_levels
    return {int(match.group(1)) for match in _NATAS_LEVEL_RE.finditer(text or "")}


def _entry_levels(entry: dict) -> set[int]:
    """条目自称针对哪几关（id/title/triggers 里的 natas<N>）。"""
    blob = " ".join([
        str(entry.get("id") or ""),
        str(entry.get("title") or ""),
        " ".join(str(item) for item in (entry.get("triggers") or [])),
    ])
    return _levels(blob)


def _level_compatible(entry: dict, query_levels: set[int],
                      current_level: int | None = None) -> bool:
    """natas 专用条目只对同一关生效，避免 natas11 的 XOR 知识污染 natas14/12。

    有 ``current_level``（题目 URL/描述给出的当前关）时以它为准：页面正文里
    常出现 “The password for natas15 is …”，不能因此把 natas15 的条目带进来。
    没有关卡号的通用条目（如 natas 口令探测）不受限制；非 natas 查询也不受限。
    """
    entry_levels = _entry_levels(entry)
    if not entry_levels:
        return True
    if current_level is not None:
        return current_level in entry_levels
    return not query_levels or bool(entry_levels & query_levels)


class KnowledgeStore:
    def __init__(self, root: str | Path = "knowledge"):
        self.root = Path(root)

    def _entry_paths(self, include_candidates: bool = False) -> list[tuple[str, Path]]:
        folders = ["curated", "candidates"] if include_candidates else ["curated"]
        pairs = []
        for folder in folders:
            for path in sorted((self.root / folder).glob("*.json")):
                pairs.append((folder, path))
        return pairs

    def _load(self, path: Path) -> dict | None:
        try:
            entry = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return entry if isinstance(entry, dict) else None

    def match_triggers(self, text: str, limit: int = 3,
                       level: int | None = None) -> list[dict]:
        """按条目里的 ``triggers``（正则）匹配当前线索。

        与关键词检索相比，触发器可以写"更强的条件"，例如
        ``"blacklist\\s*=\\s*array"``，命中就意味着"已经拿到了过滤器源码"，
        比靠中文分词可靠得多。
        """
        lowered = (text or "").lower()
        if not lowered.strip():
            return []
        query_levels = _levels(text)
        hits = []
        for folder, path in self._entry_paths():
            entry = self._load(path)
            if not entry or not _level_compatible(entry, query_levels, level):
                continue
            triggers = [str(item) for item in (entry.get("triggers") or []) if item]
            matched = [item for item in triggers if re.search(item, lowered, flags=re.IGNORECASE)]
            if not matched:
                continue
            hits.append({**entry, "status": "curated" if folder == "curated" else "candidate",
                         "matched_triggers": matched, "trigger_hits": len(matched)})
        hits.sort(key=lambda item: (-item["trigger_hits"], item.get("id", "")))
        return hits[:max(1, min(limit, 5))]

    def playbook(self, text: str, category: str | None = None,
                 limit_steps: int = 8, per_entry_steps: int = 4,
                 level: int | None = None) -> dict:
        """把命中的知识条目里的 ``playbook`` 合并成一条可执行起手式。

        返回 ``{"steps": [...], "skills": [...], "sources": [...], "budget": int}``。
        ``budget`` 是各条目建议步数的最大值，用来给模型一个"几步内该收"的信号。

        ``per_entry_steps`` 限制单条目贡献的步数：否则一条 7 步的通用条目会把
        8 步预算吃光，真正对症的条目（如盲注）根本没机会出现在提示词里。
        """
        candidates = self.match_triggers(text, limit=3, level=level)
        query_levels = _levels(text)
        if category:
            for _folder, path in self._entry_paths():
                entry = self._load(path)
                if (entry and entry.get("category") == category
                        and _level_compatible(entry, query_levels, level)
                        and entry not in candidates):
                    candidates.append({**entry, "status": "curated", "matched_triggers": ["category"]})
                    if len(candidates) >= 4:
                        break

        steps: list[str] = []
        skills: list[str] = []
        sources: list[str] = []
        budgets = [0]
        # 只在 natas（显式 level）下限制单条目步数；其它题保持原来的合并行为，
        # 避免 pwn/crypto 等 5-7 步的起手式被截断。
        cap = per_entry_steps if level is not None else None
        for entry in candidates:
            taken = 0
            for step in entry.get("playbook") or []:
                if cap is not None and taken >= cap:
                    break
                step = str(step).strip()
                if not step:
                    continue
                if step not in steps:
                    steps.append(step)
                    taken += 1
            if entry.get("skill") and entry["skill"] not in skills:
                skills.append(str(entry["skill"]))
            if entry.get("id"):
                sources.append(str(entry["id"]))
            try:
                budgets.append(int(entry.get("budget") or 0))
            except (TypeError, ValueError):
                pass
        return {"steps": steps[:limit_steps], "skills": skills, "sources": sources,
                "budget": max(budgets)}

    def search(self, query: str, limit: int = 3, include_candidates: bool = False,
               level: int | None = None) -> list[dict]:
        query_terms = terms(query)
        if not query_terms:
            return []
        query_levels = _levels(query)
        hits = []
        for folder, path in self._entry_paths(include_candidates):
            entry = self._load(path)
            if not entry or not _level_compatible(entry, query_levels, level):
                continue
            searchable = " ".join(str(entry.get(key, "")) for key in
                                  ("title", "category", "tags", "lesson", "applicability"))
            # 触发器命中比分词更重要：它能把 "natas14 登录查看 mysqli" 精确对到
            # natas14 条目，而不是让 "natas/password" 这种通用词把别的关卡条目顶上来。
            trigger_hits = sum(
                1 for trigger in (entry.get("triggers") or [])
                if trigger and re.search(str(trigger), query, re.IGNORECASE))
            score = len(query_terms & terms(searchable)) + 5 * trigger_hits
            if not score:
                continue
            hits.append({**entry, "status": "curated" if folder == "curated" else "candidate",
                         "score": score, "trigger_hits": trigger_hits})
        hits.sort(key=lambda hit: (-hit["score"], hit.get("id", "")))
        return hits[:max(1, min(limit, 5))]

    def record(self, *, title: str, category: str, lesson: str, applicability: str,
               evidence_steps: list[int], history: list[dict], checkpoint: str,
               automatic: bool = False) -> dict:
        available = {item.get("step"): item for item in history
                     if item.get("observation") is not None and
                     item.get("action") not in {"read_skill", "search_knowledge", "record_knowledge"}}
        steps = sorted(set(evidence_steps))
        if not steps or any(step not in available for step in steps):
            raise ValueError("证据必须引用本次运行中已完成的实验步骤，不能引用技能读取或知识记录")
        content = {"title": redact(title), "category": redact(category),
                   "lesson": redact(lesson), "applicability": redact(applicability)}
        fingerprint = hashlib.sha256(json.dumps(content, ensure_ascii=False, sort_keys=True).encode()).hexdigest()[:20]
        directory = self.root / "candidates"
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{fingerprint}.json"
        evidence = []
        for step in steps:
            item = available[step]
            result = item.get("tool_result") or {}
            meta = result.get("metadata") or {}
            evidence.append({"step": step, "action": item.get("action"), "ok": result.get("ok"),
                             "status": meta.get("status"), "exit_code": meta.get("exit_code"),
                             "observation_sha256": hashlib.sha256(item["observation"].encode()).hexdigest()})
        source = {"checkpoint": Path(checkpoint).name, "evidence": evidence}
        if path.exists():
            entry = json.loads(path.read_text(encoding="utf-8"))
            if source not in entry["sources"]:
                entry["sources"].append(source)
        else:
            entry = {"id": fingerprint, **content, "status": "candidate", "automatic": automatic,
                     "created_at": datetime.now(timezone.utc).isoformat(), "sources": [source]}
        # No raw HTTP bodies, request headers, commands, target URLs, or flag values copied here.
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(entry, ensure_ascii=False, indent=2), encoding="utf-8")
        temporary.replace(path)
        return {"id": fingerprint, "status": "candidate", "path": str(path),
                "message": "待验证案例已保存；引用步骤仅证明发生过实验，不证明结论正确或题型新颖。"}

    def promote(self, entry_id: str, review_note: str) -> Path:
        if not re.fullmatch(r"[a-f0-9]{20}", entry_id) or not review_note.strip():
            raise ValueError("需要有效案例 ID 和非空复核说明")
        entry = json.loads((self.root / "candidates" / f"{entry_id}.json").read_text(encoding="utf-8"))
        entry.update(status="curated", review_note=redact(review_note),
                     reviewed_at=datetime.now(timezone.utc).isoformat())
        destination = self.root / "curated" / f"{entry_id}.json"
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(entry, ensure_ascii=False, indent=2), encoding="utf-8")
        return destination


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="人工复核本地 CTF 候选知识后提升为可默认检索的条目")
    parser.add_argument("entry_id")
    parser.add_argument("--note", required=True, help="已验证的条件、结果和限制")
    parser.add_argument("--root", default="knowledge")
    options = parser.parse_args()
    print(KnowledgeStore(options.root).promote(options.entry_id, options.note))
