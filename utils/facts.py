"""代码维护的“事实板”（Fact Sheet）。

目的：把已经验证过的关键事实（泄露的过滤器源码、可注入点、已试载荷及其响应、
是否停滞）从 LLM 的滑动上下文里独立出来。所有字段都由程序从 history 确定性
重新计算，不依赖模型自述，因此：

- 30 步之后仍然记得第 3 步泄露的 WAF 黑名单；
- 能看出“最近 N 步没有产生任何新的目标响应”，而不是逐条比对摘要；
- 能在 checkpoint 恢复后自动重建，不需要模型重新侦察。

“目标响应指纹”只认 http_request 的 ``body_sha256``。``run_command`` 的输出里
含有命令回声（例如 ``=== $u ===``），文本哈希每次都不同，用它判断“响应是否变化”
会产生大量假阳性 —— 这正是本模块区分“指纹”与“显示摘要”的原因。
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from typing import Any, Dict, Iterable, List, Optional

SKIP_ACTIONS = {"read_skill", "search_knowledge", "record_knowledge", "bypass_lab"}
NETWORK_TOOLS = {"http_request", "dirsearch_scan", "nmap_scan", "sqlmap_check"}
_TAG_RE = re.compile(r"</?[A-Za-z][^>]{0,400}>")
_SPACE_RE = re.compile(r"\s+")
_URL_RE = re.compile(r"https?://", re.IGNORECASE)
_FILTER_ARRAY_RE = re.compile(
    r"(?:blacklist|deny(?:list)?|block(?:ed|list)?|filter\w*)\s*=\s*(?:array\s*\(|\[)(?P<body>.*?)(?:\)|\])",
    re.IGNORECASE | re.DOTALL,
)
_TOKEN_RE = re.compile(r"""["']([^"'\s]{1,24})["']""")
_MULTIPART_NAME_RE = re.compile(r'name="([^"]{1,64})"')
_INPUT_NAME_RE = re.compile(r"<input\b[^>]*\bname\s*=\s*[\"']?([^\"'\s>/]+)", re.IGNORECASE)


def _form_param_names(text: str) -> set[str]:
    """页面里真实存在的表单字段名（用于区分“真实表单”和“模型自己发过的参数”）。"""
    return {match.group(1).lower() for match in _INPUT_NAME_RE.finditer(text or "")}


def clean_text(text: str) -> str:
    """去掉 HTML 高亮标签并还原实体，便于对源码做正则提取。"""
    stripped = _TAG_RE.sub(" ", text or "")
    return html.unescape(stripped).replace("\xa0", " ")


def norm_text(text: str) -> str:
    return _SPACE_RE.sub(" ", text or "").strip()


def action_signature(action: str, args: Any) -> str:
    """归一化动作签名：忽略 timeout 等非语义字段与空白差异。

    事实板、跨运行历史与动作守卫共用同一套归一化，避免"看起来一样但字符串不同"
    导致重复动作漏检。
    """
    payload = dict(args or {}) if isinstance(args, dict) else {"value": args}
    payload.pop("timeout", None)
    text = json.dumps({"action": action, "args": payload}, ensure_ascii=False, sort_keys=True)
    return norm_text(text)


def target_fingerprint(item: Dict[str, Any], sig_len: int = 12) -> Optional[str]:
    """目标响应指纹：只使用真实 HTTP 响应的摘要，避免被命令回声污染。"""
    meta = (item.get("tool_result") or {}).get("metadata") or {}
    body_sha = meta.get("body_sha256")
    if not body_sha:
        return None
    return f"{str(body_sha)[:sig_len]}/{meta.get('status')}/{meta.get('body_bytes_read')}"


def response_signature(item: Dict[str, Any], sig_len: int = 12) -> Optional[str]:
    """用于展示的响应摘要：没有 body_sha256 时退化为输出文本哈希。"""
    fingerprint = target_fingerprint(item, sig_len)
    if fingerprint:
        return fingerprint
    result = item.get("tool_result") or {}
    output = result.get("output")
    if output is None:
        output = item.get("observation") or ""
    output = output if isinstance(output, str) else str(output)
    output = norm_text(output)
    if not output:
        return None
    return "txt/" + hashlib.sha256(output.encode("utf-8")).hexdigest()[:sig_len]


def _touches_target(item: Dict[str, Any]) -> bool:
    """该步骤是否在向靶场取证据（本地命令、纯文本分析不算）。"""
    action = str(item.get("action") or "")
    if action in NETWORK_TOOLS:
        return True
    if action in {"run_command", "run_python"}:
        args = item.get("action_input") or {}
        text = " ".join(str(value) for value in args.values() if isinstance(value, str))
        return bool(_URL_RE.search(text))
    return False


def extract_filter_models(text: str) -> List[Dict[str, Any]]:
    """从观察文本中提取“黑名单 + 替换语义”，例如 PHP 的 waf() 源码。"""
    cleaned = clean_text(text)
    models: List[Dict[str, Any]] = []
    for match in _FILTER_ARRAY_RE.finditer(cleaned):
        tokens = [token for token in _TOKEN_RE.findall(match.group("body")) if token]
        if len(tokens) < 2:
            continue
        window = cleaned[max(0, match.start() - 200): match.end() + 200].lower()
        if "str_ireplace" in window:
            semantics = "str_ireplace：单趟扫描、非重叠、替换为空、大小写不敏感"
        elif "str_replace" in window:
            semantics = "str_replace：单趟扫描、非重叠、替换为空"
        elif "preg_replace" in window:
            semantics = "preg_replace：正则替换"
        elif "preg_match_all" in window or "preg_match" in window:
            semantics = "preg_match：命中即拦截（不是替换语义）"
        else:
            semantics = "黑名单替换（具体语义未确认）"
        models.append({
            "tokens": tokens,
            "semantics": semantics,
            "snippet": norm_text(match.group(0))[:160],
        })
    return models


def _params_from_body(body: Optional[str]) -> List[str]:
    if not body:
        return []
    if body.lstrip().startswith("--"):
        return _MULTIPART_NAME_RE.findall(body)[:12]
    keys = [part.split("=", 1)[0] for part in body.split("&") if part]
    return [key for key in keys if key][:12]


def _sink_from_item(item: Dict[str, Any], response_text: str = "") -> Optional[Dict[str, Any]]:
    if item.get("action") != "http_request":
        return None
    args = item.get("action_input") or {}
    url = str(args.get("url") or "")
    if not url:
        return None
    method = str(args.get("method") or "GET").upper()
    params = _params_from_body(args.get("body"))
    if "?" in url:
        query = url.split("?", 1)[1]
        params = list(dict.fromkeys(params + [p.split("=", 1)[0] for p in query.split("&") if p]))
    if not params and method == "GET":
        return None
    # origin 只用于提示词：真实表单里的字段才配叫"候选注入点"；
    # 模型自己 POST 过的参数可能打在一个根本不存在的端点上（幻觉表单），不能反推成事实。
    origin = "form" if params and set(params) <= _form_param_names(response_text) else "request"
    return {"url": url, "method": method, "params": params, "step": item.get("step"),
            "origin": origin}


def _response_text(item: Dict[str, Any], observation: Any) -> str:
    """取该步的完整响应正文：优先 tool_result.output（未被观察截断）。"""
    result = item.get("tool_result") or {}
    output = result.get("output") if isinstance(result, dict) else None
    return str(output if output is not None else (observation or ""))


def _short_input(args: Any, limit: int = 70) -> str:
    if not isinstance(args, dict):
        return str(args)[:limit]
    for key in ("command", "body", "url", "data", "code", "target", "payload", "target_url"):
        value = args.get(key)
        if isinstance(value, str) and value.strip():
            return f"{key}={norm_text(value)[:limit]}"
    return norm_text(json.dumps(args, ensure_ascii=False, sort_keys=True))[:limit]


# 对外暴露同一个格式化函数，供跨运行历史复用。
short_input = _short_input


def build_facts(
    history: Iterable[Dict[str, Any]],
    challenge: Optional[Dict[str, Any]] = None,
    max_steps: int = 30,
    max_tried: int = 24,
    prior: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """从完整历史重建事实板（幂等，可在 checkpoint 恢复后直接调用）。

    ``prior`` 是跨运行历史（``utils.prior.load_prior_attempts`` 的返回值）：
    用于在 resume 或新开一轮时，把"上一次已经试过且响应没变"的动作标成已穷尽。
    """
    history = list(history or [])
    prior = prior or {}
    prior_attempts = list(prior.get("attempts") or [])

    fingerprints: List[Optional[str]] = []
    is_new_fingerprint: List[bool] = []
    seen: set = set()
    for item in history:
        fingerprint = target_fingerprint(item) if item.get("observation") is not None else None
        fingerprints.append(fingerprint)
        is_new_fingerprint.append(bool(fingerprint) and fingerprint not in seen)
        if fingerprint:
            seen.add(fingerprint)

    filters: List[Dict[str, Any]] = []
    sinks: List[Dict[str, Any]] = []
    responses: Dict[str, Dict[str, Any]] = {}
    tried: List[Dict[str, Any]] = []

    for index, item in enumerate(history):
        observation = item.get("observation")
        if observation is None:
            continue
        for model in extract_filter_models(str(observation)):
            model = dict(model, step=item.get("step"))
            if not any(existing["tokens"] == model["tokens"] for existing in filters):
                filters.append(model)

        sink = _sink_from_item(item, _response_text(item, observation))
        if sink and not any(
            existing["url"] == sink["url"]
            and existing["method"] == sink["method"]
            and existing["params"] == sink["params"]
            for existing in sinks
        ):
            sinks.append(sink)

        fingerprint = fingerprints[index]
        if fingerprint:
            entry = responses.setdefault(fingerprint, {"count": 0, "steps": []})
            entry["count"] += 1
            entry["steps"].append(item.get("step"))

        if str(item.get("action") or "") in SKIP_ACTIONS:
            continue
        tried.append({
            "step": item.get("step"),
            "action": item.get("action"),
            "input": _short_input(item.get("action_input")),
            "sig": fingerprint,
            "new": is_new_fingerprint[index],
        })

    # 相同指纹的连续长度（对 run_command 无指纹，故通常很短）
    constant_streak = 0
    for item in reversed(history):
        fingerprint = target_fingerprint(item)
        if not fingerprint:
            continue
        if not constant_streak:
            constant_streak = 1
            last = fingerprint
        elif fingerprint == last:
            constant_streak += 1
        else:
            break

    # 停滞：距离最近一次“新的目标响应”已经过去多少步（不含纯规划动作与本地分析）
    stale_steps = 0
    for index in range(len(history) - 1, -1, -1):
        item = history[index]
        if item.get("observation") is None:
            break
        if str(item.get("action") or "") in SKIP_ACTIONS:
            continue
        if not _touches_target(item):
            continue
        if fingerprints[index] and is_new_fingerprint[index]:
            break
        stale_steps += 1

    # ---- 已穷尽尝试：再发一次也不会得到新证据 ----
    fingerprint_frequency: Dict[str, int] = {sig: entry["count"] for sig, entry in responses.items()}
    for attempt in prior_attempts:
        signature_of_response = attempt.get("sig")
        if signature_of_response:
            fingerprint_frequency[signature_of_response] = fingerprint_frequency.get(signature_of_response, 0) + 1

    exhausted: List[Dict[str, Any]] = []
    exhausted_sigs: set = set()

    def _add_exhausted(sig: str, step: Any, display: str, source: str) -> None:
        if not sig or sig in exhausted_sigs:
            return
        exhausted_sigs.add(sig)
        exhausted.append({"sig": sig, "step": step, "input": display, "source": source})

    for index, item in enumerate(history):
        action = str(item.get("action") or "")
        if item.get("observation") is None or action in SKIP_ACTIONS:
            continue
        # 同一目标指纹在本次或历史运行里已出现过 ⇒ 这次没有带来新信息
        if fingerprints[index] and not is_new_fingerprint[index]:
            _add_exhausted(action_signature(action, item.get("action_input") or {}),
                           item.get("step"), _short_input(item.get("action_input")), "本次运行")

    for attempt in prior_attempts:
        signature_of_response = attempt.get("sig")
        if not signature_of_response:
            continue  # 无响应指纹的命令不判为穷尽，避免误伤正常的本地分析
        if fingerprint_frequency.get(signature_of_response, 0) < 2:
            continue  # 只出现过一次的响应（如首页基线）仍然值得重取
        _add_exhausted(str(attempt.get("signature") or ""), attempt.get("step"),
                       str(attempt.get("input") or ""), str(attempt.get("run") or "历史运行"))

    # 所有试过的载荷（去重、保序），用于提示"这些已经试过"
    attempted_payloads: List[str] = []
    for entry in tried:
        text = str(entry.get("input") or "")
        if text and text not in attempted_payloads:
            attempted_payloads.append(text)
    for attempt in prior_attempts:
        text = str(attempt.get("input") or "")
        if text and text not in attempted_payloads:
            attempted_payloads.append(text)

    challenge = challenge or {}
    steps_done = len(history)
    return {
        "target": challenge.get("url") or "",
        "filters": filters,
        "sinks": sinks,
        "responses": responses,
        "tried": tried[-max_tried:],
        "attempted_payloads": attempted_payloads[-16:],
        "exhausted": exhausted[-40:],
        "skill_notes": {"notes": [], "data": {}},
        "prior": {
            "runs": [run.get("run") for run in (prior.get("runs") or [])],
            "count": len(prior_attempts),
        },
        "new_response_count": sum(1 for entry in responses.values() if entry["count"] >= 1),
        "constant_streak": constant_streak,
        "stale_steps": stale_steps,
        "steps_done": steps_done,
        "steps_left": max(0, int(max_steps) - steps_done),
    }


def initial_facts(challenge: Optional[Dict[str, Any]] = None, max_steps: int = 30) -> Dict[str, Any]:
    """新任务的空事实板。"""
    return build_facts([], challenge=challenge, max_steps=max_steps)


def _render_filter(index: int, model: Dict[str, Any]) -> str:
    tokens = "/".join(str(token) for token in model.get("tokens", []))
    hint = ""
    semantics = str(model.get("semantics", ""))
    if "替换为空" in semantics:
        hint = "；替换为空的单趟替换 ⇒ 双写可复原（oorr→or、seselectlect→select）"
    return f"[过滤器 {index}] 来自 step {model.get('step')}：tokens = {tokens}；语义 {semantics}{hint}"


def render_facts(facts: Optional[Dict[str, Any]], max_chars: int = 2400) -> str:
    """把事实板渲染成精简文本，用于注入提示词。"""
    if not facts:
        return "暂无。"

    lines: List[str] = []
    if facts.get("target"):
        lines.append(f"[目标] {facts['target']}")
    for index, model in enumerate(facts.get("filters") or [], start=1):
        lines.append(_render_filter(index, model))
    form_sinks = [sink for sink in (facts.get("sinks") or []) if sink.get("origin") != "request"]
    for sink in form_sinks[:3]:
        params = ",".join(sink.get("params") or []) or "(无显式参数)"
        lines.append(f"[候选注入点] {sink.get('method')} {sink.get('url')} 参数 {params}（step {sink.get('step')}）")
    request_sinks = [sink for sink in (facts.get("sinks") or []) if sink.get("origin") == "request"]
    if request_sinks:
        sink = request_sinks[-1]
        params = ",".join(sink.get("params") or []) or "(无显式参数)"
        lines.append(
            f"[已交互端点] {sink.get('method')} {sink.get('url')} 参数 {params}（step {sink.get('step')}；"
            "响应中未见对应表单，这些只是已发送过的请求参数，不能当作注入点）"
        )

    responses = facts.get("responses") or {}
    if responses:
        ranked = sorted(responses.items(), key=lambda kv: -kv[1]["count"])[:3]
        parts = []
        for signature, entry in ranked:
            steps = ",".join(str(s) for s in entry["steps"][:8])
            parts.append(f"{signature} ×{entry['count']}（step {steps}）")
        lines.append("[目标响应基线] " + "；".join(parts) + f"；不同响应数 = {len(responses)}")

    # 技能分析器给出的结论（内容由技能决定，事实板只负责渲染）
    for line in ((facts.get("skill_notes") or {}).get("notes") or []):
        lines.append(str(line))

    stale = int(facts.get("stale_steps") or 0)
    if stale >= 3:
        lines.append(
            f"[停滞告警] 距离最近一次新的目标响应已经过去 {stale} 步。"
            "继续改文件名、参数名、目录或扫描目标不会产生新证据；必须更换假设类别"
            "（按当前路由和最近观察里的源码/响应线索重新选择），"
            "或先做一次阳性对照证明入口会随输入变化。"
        )

    prior = facts.get("prior") or {}
    attempted = facts.get("attempted_payloads") or []
    exhausted = facts.get("exhausted") or []
    steps_left = int(facts.get("steps_left") or 0)
    if steps_left <= 8:
        lines.append(
            f"[收尾提醒] 只剩 {steps_left} 步：优先执行能**直接产出 flag** 的动作（导出数据 → 登录 → 提交），"
            "不要再做“验证注入是否存在”这类侦察；已经能回显数据就继续把数据取完。"
        )
    if prior.get("count"):
        runs = "、".join(str(run) for run in (prior.get("runs") or [])[:3])
        lines.append(f"[跨运行历史] 已加载 {prior['count']} 条此前运行的尝试（{runs}），这些组合不再具备新证据价值。")
    if attempted:
        lines.append("[已试载荷汇总] 以下输入已经试过，重复发送不会产生新响应，请换未出现过的假设：")
        for text in attempted[-8:]:
            lines.append(f"  - {text}")
    if exhausted:
        lines.append(f"[已穷尽] {len(exhausted)} 个动作/参数组合已确认响应未变；再次原样发送会被守卫拒绝。")

    tried = facts.get("tried") or []
    if tried:
        lines.append("[已试载荷]（新=产生了此前未出现的目标响应；重复=目标响应未变；- = 该动作无响应指纹）")
        for entry in tried[-5:]:
            if not entry.get("sig"):
                mark = "-"
            else:
                mark = "新" if entry.get("new") else "重复"
            lines.append(
                f"  - step {entry.get('step')} {entry.get('action')} {entry.get('input')} → "
                f"{entry.get('sig') or '本地/无指纹'}（{mark}）"
            )

    text = "\n".join(lines)
    if len(text) > max_chars:
        text = text[:max_chars] + f"\n...[事实板已截断，原始长度 {len(text)} 字符]"
    return text or "暂无。"
