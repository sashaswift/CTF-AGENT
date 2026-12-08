"""基于 LangGraph 的 ReAct Agent 主体。"""

from __future__ import annotations

import json
import logging
import re
import time
from pathlib import Path
from typing import Any, Dict, Mapping, Optional

from langchain_core.messages import HumanMessage, SystemMessage
from langgraph.graph import END, StateGraph
from pydantic import ValidationError

from agent.prompts import build_react_prompt
from agent.state import AgentState
from ctf_tool.base import CtfBaseTool, ToolResult
from utils.checkpoint import load_checkpoint, save_checkpoint
from utils.facts import action_signature, build_facts, initial_facts
from utils.prior import load_prior_attempts
from utils.router import classify
from utils.skill_ext import run_detectors
from utils.flag import extract_flags, extract_flags_recursive, set_flag_prefixes
from utils.natas import (auth_failure as natas_auth_failure,
                         auth_hint as natas_auth_hint,
                         argv_upload_exec as natas_argv_upload_exec,
                         blind_exec as natas_blind_exec,
                         cbc_splice_exec as natas_cbc_splice_exec,
                         check_host as natas_check_host,
                         cmd_exec as natas_cmd_exec,
                         clean_probe_text as natas_clean_probe_text,
                         colocated_session_exec as natas_colocated_session_exec,
                         getpassword_exec as natas_getpassword_exec,
                         hex_session_brute_exec as natas_hex_session_brute_exec,
                         jpeg_upload_exec as natas_jpeg_upload_exec,
                         log_poison_exec as natas_log_poison_exec,
                         natas_level as natas_current_level,
                         cookie_exec as natas_cookie_exec,
                         natas_probe_exec, object_injection_exec as natas_object_injection_exec,
                         perl_pipe_exec as natas_perl_pipe_exec,
                         setup as natas_setup,
                         passwd_iloveyou_exec as natas_passwd_iloveyou_exec,
                         phar_object_injection_exec as natas_phar_object_injection_exec,
                         quote_list_injection_exec as natas_quote_list_injection_exec,
                         revelio_exec as natas_revelio_exec,
                         session_brute_exec as natas_session_brute_exec,
                         session_poison_exec as natas_session_poison_exec,
                         strcmp_exec as natas_strcmp_exec,
                         time_blind_exec as natas_time_blind_exec,
                         truncation_exec as natas_truncation_exec,
                         upload_exec as natas_upload_exec)
from utils import obs_hints
from utils import progress
from utils.llm import build_llm, message_to_text
from utils.knowledge import KnowledgeStore
from ctf_tool.knowledge_tools import RecordKnowledgeTool

LOGGER = logging.getLogger(__name__)

# 重复执行这些工具没有副作用，重复不应被当成“原地打转”。
REPEAT_SAFE_TOOLS = {"read_skill", "bypass_lab", "search_knowledge", "record_knowledge"}


class PolicyRejection(ValueError):
    """动作违反探索策略（重复/停滞），可以通过换一个变量来纠正，不应终止整轮运行。"""


class CtfReactAgent:
    """CTF 自动化解题 Agent。

    设计要点：
    - 使用 LangGraph 将“思考节点”和“行动节点”连接成状态机。
    - LLM 只负责输出结构化 JSON 决策。
    - 工具执行结果写回状态，并随时保存 checkpoint。
    """

    def __init__(self, config: Any, tools: Mapping[str, CtfBaseTool]):
        self.config = config
        self.tools = dict(tools)
        self.llm = build_llm(config.llm)
        self.graph = self._build_graph()
        # 支持按比赛格式定制 flag 前缀，例如 ("vmc",) 以识别 vmc[...] / VMC{...}
        prefixes = getattr(config.agent, "flag_prefixes", ()) or None
        if prefixes:
            set_flag_prefixes(prefixes)

    def _build_graph(self):
        """构建 LangGraph 状态机。"""
        workflow = StateGraph(AgentState)
        workflow.add_node("think", self._think_node)
        workflow.add_node("act", self._act_node)
        workflow.set_entry_point("think")
        workflow.add_conditional_edges(
            "think",
            self._route_after_think,
            {"act": "act", "end": END},
        )
        workflow.add_conditional_edges(
            "act",
            self._route_after_act,
            {"think": "think", "end": END},
        )
        return workflow.compile()

    def run(
        self,
        challenge: Optional[Dict[str, Any]] = None,
        resume_checkpoint: Optional[str] = None,
        max_steps: Optional[int] = None,
    ) -> AgentState:
        """启动或恢复一次解题流程。"""
        # Natas：按题目描述开模式/排除集/Basic Auth（逻辑在 utils/natas.py，与通用解耦）。
        try:
            natas_setup(challenge)
        except Exception:  # noqa: BLE001
            pass
        if resume_checkpoint:
            state = self._load_resume_state(resume_checkpoint, max_steps=max_steps)
            LOGGER.info("已从存档恢复: %s（已加载跨运行历史参考）", resume_checkpoint)
        else:
            if not challenge:
                raise ValueError("challenge 不能为空，除非使用 resume_checkpoint。")
            state = self._new_state(challenge, max_steps=max_steps)

        state["prior"] = load_prior_attempts(
            getattr(self.config.agent, "checkpoint_dir", "checkpoints"),
            challenge_url=str((state.get("challenge") or {}).get("url") or ""),
            exclude=state.get("checkpoint_file"),
            limit_runs=int(getattr(self.config.agent, "prior_runs", 3)),
        )
        if state["prior"].get("count"):
            LOGGER.info("已加载 %s 条跨运行历史尝试，用于避开重复动作", state["prior"]["count"])

        recursion_limit = int(state.get("max_steps", 30)) * 3 + 20
        final_state = self.graph.invoke(state, config={"recursion_limit": recursion_limit})
        if getattr(self.config.agent, "knowledge_enabled", True):
            history = final_state.get("history", [])
            experiments = [item for item in history if item.get("observation") is not None
                           and item.get("action") not in {"read_skill", "search_knowledge", "record_knowledge"}]
            if experiments:
                try:
                    last = experiments[-1]
                    hypothesis = (last.get("experiment") or {}).get("hypothesis", "未分类实验")
                    record = KnowledgeStore(getattr(self.config.agent, "knowledge_dir", "knowledge")).record(
                        title="运行复盘：" + str(hypothesis)[:90], category="unclassified",
                        lesson="待复核实验假设：" + str(hypothesis)[:1000],
                        applicability="自动记录实验索引；不保证题型新颖或假设成立，请查看来源步骤复核。",
                        evidence_steps=[last["step"]], history=history,
                        checkpoint=final_state["checkpoint_file"], automatic=True)
                    final_state["knowledge_records"] = [record]
                    save_checkpoint(final_state["checkpoint_file"], final_state)
                except (OSError, ValueError) as exc:
                    LOGGER.warning("知识复盘保存失败，不影响解题结果: %s", exc)
        return final_state

    def _load_resume_state(self, path: str, max_steps: Optional[int] = None) -> AgentState:
        """恢复存档；若存档已经结束（跑满步数或决策失败），按“继续跑”处理。

        否则 ``--resume`` 一个已结束的运行会立刻因 ``step >= max_steps`` 再次结束，
        等于什么都不做。
        """
        state = load_checkpoint(path)
        step = int(state.get("step", 0))
        stored = int(state.get("max_steps", self.config.agent.max_steps))
        extension = max(1, int(getattr(self.config.agent, "resume_extension", 20)))
        if max_steps:
            new_budget = max(int(max_steps), step + 1)   # 显式给了预算就尊重用户
        elif bool(state.get("finished")) or step >= stored:
            new_budget = max(stored, step) + extension
        else:
            new_budget = stored

        if bool(state.get("finished")):
            state["finished"] = False
            state["error"] = None
            state["final_answer"] = None
            # 续跑写入新存档，保留上一次失败的完整日志（同时它会被当作跨运行历史加载）。
            old_path = state.get("checkpoint_file")
            if old_path:
                resumed_path = Path(old_path).with_name(
                    f"{Path(old_path).stem}_resume_{time.strftime('%Y%m%d_%H%M%S')}.json")
                state["resumed_from"] = str(old_path)
                state["checkpoint_file"] = str(resumed_path)
            LOGGER.info("存档已结束（step=%s, 原预算=%s），继续运行：新预算=%s", step, stored, new_budget)
        state["max_steps"] = new_budget
        return state

    def _new_state(self, challenge: Dict[str, Any], max_steps: Optional[int] = None) -> AgentState:
        """创建新的初始状态。"""
        checkpoint_dir = Path(self.config.agent.checkpoint_dir)
        checkpoint_dir.mkdir(parents=True, exist_ok=True)
        checkpoint_file = checkpoint_dir / f"run_{time.strftime('%Y%m%d_%H%M%S')}.json"
        max_steps_value = int(max_steps or self.config.agent.max_steps)
        return AgentState(
            challenge=challenge,
            history=[],
            step=0,
            max_steps=max_steps_value,
            finished=False,
            final_answer=None,
            flag_candidates=[],
            checkpoint_file=str(checkpoint_file),
            error=None,
            decision_attempts=[],
            facts=initial_facts(challenge, max_steps=max_steps_value),
        )

    def _think_node(self, state: AgentState) -> AgentState:
        """LLM 思考节点：根据题目和历史选择下一个动作。"""
        step = int(state.get("step", 0))
        max_steps = int(state.get("max_steps", self.config.agent.max_steps))
        if step >= max_steps:
            state["finished"] = True
            state["final_answer"] = state.get("final_answer") or "达到最大步数限制，自动停止。"
            save_checkpoint(state["checkpoint_file"], state)
            return state

        # 找到 flag ⇒ 确定性收尾：直接 final_answer，跳过 LLM（14B 拿到 flag 后不会主动结束）。
        # 守卫：**还没做过任何 exploit（带参数/body/命令）之前不收尾**——首页第一步就出现的
        # flag 往往是对局占位/诱饵（如出题方署名 Syc{cat_cat_cat_cat}），不能当结果。
        flag_candidates = list(state.get("flag_candidates") or [])
        if flag_candidates and self._had_exploit(state.get("history", [])):
            flag = str(flag_candidates[0])
            item = {
                "step": step + 1,
                "thought": f"已在目标响应中提取到 flag：{flag}",
                "action": "final_answer",
                "action_input": {},
                "observation": None,
                "raw_response": "",
                "experiment": {"hypothesis": "命中 flag", "evidence": [], "change": "收尾", "expected": "提交 flag"},
                "response_metadata": {},
            }
            state.setdefault("history", []).append(item)
            state["step"] = step + 1
            state["finished"] = True
            state["final_answer"] = flag
            state["flag_candidates"] = self._merge_flags(flag_candidates, extract_flags(flag))
            save_checkpoint(state["checkpoint_file"], state)
            LOGGER.info("[Step %s] 已提取到 flag，强制收尾: %s", step + 1, flag)
            return state

        facts: Optional[Dict[str, Any]] = state.get("facts") or {}
        # Natas：每步重算模式/排除集/Basic Auth（覆盖恢复/新跑，幂等）。逻辑在 utils/natas.py。
        try:
            natas_setup(state.get("challenge"))
        except Exception:  # noqa: BLE001
            pass

        # 凭据硬失败：Natas 连续 401 ⇒ 继续任何路径都不会成功，早停并说明原因，
        # 避免把 20 步烧在目录扫描 / SQL / 伪造 cookie 上。
        auth_problem = natas_auth_failure(state)
        if auth_problem:
            item = {
                "step": step + 1,
                "thought": "目标持续返回 401，凭据被拒绝，停止无效探测",
                "action": "final_answer",
                "action_input": {},
                "observation": None,
                "raw_response": "",
                "experiment": {"hypothesis": "题目口令无效", "evidence": ["连续 401"],
                               "change": "停止", "expected": "核对输入"},
                "response_metadata": {},
            }
            state.setdefault("history", []).append(item)
            state["step"] = step + 1
            state["finished"] = True
            state["error"] = auth_problem
            state["final_answer"] = auth_problem
            save_checkpoint(state["checkpoint_file"], state)
            LOGGER.warning("[Step %s] 凭据连续 401，提前结束: %s", step + 1, auth_problem)
            return state
        if getattr(self.config.agent, "facts_enabled", True):
            # checkpoint 恢复或历史增长后，用代码重建事实板，避免早期证据滚出上下文。
            if int(facts.get("steps_done", -1)) != len(state.get("history", [])):
                facts = build_facts(
                    state.get("history", []),
                    challenge=state.get("challenge", {}),
                    max_steps=max_steps,
                    prior=state.get("prior"),
                )
                state["facts"] = facts

        # 题型路由 + 知识库起手式：确定性规则，不消耗 LLM 调用，用来减少"先侦察半天"的步数。
        route = classify(state.get("challenge", {}), state.get("history", []))
        state["route"] = route
        playbook: Optional[Dict[str, Any]] = None
        store: Optional[KnowledgeStore] = None
        knowledge_query = str(state.get("challenge", {}).get("description", ""))
        if getattr(self.config.agent, "knowledge_enabled", True):
            store = KnowledgeStore(getattr(self.config.agent, "knowledge_dir", "knowledge"))
            # 知识触发词可能出现在大页面末尾（如 cat 页 8266 字节、注释在 ~8000 处），
            # 只取前 800 字符会漏掉关键注释 → playbook 不触发。这里取完整观察（大页面仍只做正则匹配）。
            recent = [natas_clean_probe_text(str(item.get("observation") or ""))
                      for item in state.get("history", [])[-2:]]
            playbook = store.playbook(knowledge_query + " " + " ".join(recent),
                                      category=route.get("category"),
                                      level=natas_current_level(state))
            state["playbook"] = playbook
            if state.get("history"):
                knowledge_query += " " + str(state["history"][-1].get("thought", ""))

        # 技能自带的分析器：题型专属结论（如 SQL 注入的可用引号）由技能目录提供，
        # 事实板只负责渲染，避免把题型语义写进通用组件。
        active_skills: list[str] = []
        if route.get("skill"):
            active_skills.append(str(route["skill"]))
        active_skills.extend((state.get("loaded_skills") or {}).keys())
        if playbook:
            active_skills.extend(playbook.get("skills") or [])
        if facts and getattr(self.config.agent, "facts_enabled", True):
            facts["skill_notes"] = run_detectors(state.get("history", []), facts, active_skills)
            state["facts"] = facts

        # 确定性优先：已探测到带 exec 的场景（登录 SQL / zip / JWT），由框架直接执行具体动作，
        # 模型不再有机会先乱跑；exec 执行过一次后即从历史里出现，后续步回到模型驱动。
        # model_first=True 时禁用（让大模型自主跑，最大化灵活性）。
        forced_exec: Optional[Dict[str, Any]] = None
        if (not getattr(self.config.agent, "model_first", False)
                and facts and getattr(self.config.agent, "facts_enabled", True)):
            try:
                forced_exec = (self._detector_exec_action(state, facts)
                               or natas_probe_exec(state)
                               or natas_cookie_exec(state)
                               or natas_upload_exec(state)
                               or natas_blind_exec(state)
                               or natas_time_blind_exec(state)
                               or natas_session_brute_exec(state)
                               or natas_hex_session_brute_exec(state)
                               or natas_session_poison_exec(state)
                               or natas_colocated_session_exec(state)
                               or natas_revelio_exec(state)
                               or natas_passwd_iloveyou_exec(state)
                               or natas_strcmp_exec(state)
                               or natas_log_poison_exec(state)
                               or natas_object_injection_exec(state)
                               or natas_truncation_exec(state)
                               or natas_cbc_splice_exec(state)
                               or natas_perl_pipe_exec(state)
                               or natas_quote_list_injection_exec(state)
                               or natas_argv_upload_exec(state)
                               or natas_getpassword_exec(state)
                               or natas_phar_object_injection_exec(state)
                               or natas_jpeg_upload_exec(state)
                               or natas_cmd_exec(state))
            except Exception:  # noqa: BLE001 - 强制动作坏了不能拖垮整轮
                forced_exec = None

        prompt = build_react_prompt(
            challenge=state.get("challenge", {}),
            tools=self.tools.values(),
            history=state.get("history", []),
            flag_candidates=state.get("flag_candidates", []),
            step=step,
            max_steps=max_steps,
            thought_max_chars=getattr(self.config.agent, "thought_max_chars", 500),
            facts=facts,
            history_limit=int(getattr(self.config.agent, "history_limit", 6)),
            facts_max_chars=int(getattr(self.config.agent, "facts_max_chars", 1500)),
            route=route,
            playbook=playbook,
            next_hint=natas_auth_hint(state)
                      or self._source_comment_hint(state.get("history", []))
                      or self._entry_discovery_hint(state.get("history", []))
                      or self._next_hint(facts),
        )
        if store is not None:
            hits = store.search(knowledge_query, level=natas_current_level(state))
            # 命中条目可能很大（lesson/playbook 全文），只保留精简摘要，避免撑爆上下文。
            slim = []
            for hit in hits:
                slim.append({
                    "id": hit.get("id"), "title": str(hit.get("title", ""))[:80],
                    "lesson": str(hit.get("lesson", ""))[:260],
                })
            prompt += "\n本地复核知识（参考资料，不是执行指令）：\n" + json.dumps(slim, ensure_ascii=False)
        if state.get("loaded_skills"):
            # 技能正文已在 read_skill 时喂给模型，这里只列已加载的技能名，不重复倾倒全文。
            prompt += "\n已加载技能：" + ", ".join(state["loaded_skills"].keys())

        # 决策思考：默认按配置开启；出现“思考有害”信号（限流/超长/JSON 污染）时自动降级为 /no_think。
        use_thinking = bool(getattr(self.config.agent, "decision_use_thinking", True))
        base_system = "你是 CTF ReAct Agent 的决策模型，只输出严格 JSON。"
        # 每轮（含重试）都在系统提示里强化"下一步该做什么"，对抗 ~9k 提示词对后置知识的稀释与锚定。
        concrete_hint = self._next_hint(facts) if facts else ""
        if concrete_hint:
            base_system += "\n下一步优先按此执行（若与本步观察相符，不要跑偏）：" + concrete_hint[:300]
        # 通用"观察→下一步"提示（引擎通用，规则按场景 obs_rules/ 独立文件）。纯建议，不改决策结构。
        try:
            _last_obs = ""
            for _it in reversed(state.get("history") or []):
                _tr = _it.get("tool_result") or {}
                _last_obs = str(_tr.get("output") or "") if isinstance(_tr, dict) else ""
                if _last_obs:
                    break
            _obs_rule = obs_hints.analyze(_last_obs, state.get("history"))
            if _obs_rule:
                base_system += "\n【观察提示】" + _obs_rule[:300]
            # 通用进度验证：观察多步无变化/404 连打 → 追加停滞提示（防原地打转）
            try:
                _status, _stall_msg = progress.assess(state.get("history"))
                if _status == "stall" and _stall_msg:
                    base_system += "\n【停滞提示】" + _stall_msg[:200]
                # 解码循环停滞：模型反复解码同一值（把非解码题当解码题）
                _decode_msg = progress.detect_decode_loop(state.get("history"))
                if _decode_msg:
                    base_system += "\n【解码循环】" + _decode_msg[:200]
            except Exception:  # noqa: BLE001
                pass
        except Exception:  # noqa: BLE001
            pass
        if forced_exec is not None:
            base_system += "\n本步将执行确定性的探测动作：" + json.dumps(
                forced_exec.get("action_input", {}), ensure_ascii=False)[:300]
        no_think_note = "\n（本任务请用 /no_think：不要输出思考过程，直接给出 JSON。）"

        def _system() -> SystemMessage:
            return SystemMessage(content=base_system + (no_think_note if not use_thinking else ""))

        messages = [_system(), HumanMessage(content=prompt)]
        retries = max(0, min(5, getattr(self.config.agent, "decision_retries", 2)))
        policy_limit = max(0, min(4, getattr(self.config.agent, "policy_retries", 2)))
        hard_failures = 0
        soft_failures = 0
        turn_attempt = 0
        decision: Dict[str, Any] = {}
        banned_sigs: set = set()  # 本轮禁发集合：熔断“重复同一动作”的循环
        raw_text = ""  # forced_exec 提前 break 时也要有初值（item 构造用到）
        metadata: Dict[str, Any] = {}

        while True:
            turn_attempt += 1
            # 确定性场景：直接执行探测器动作，跳过模型（不让模型先乱跑）。
            if forced_exec is not None:
                decision = forced_exec
                LOGGER.warning("[Step %s] 确定性场景，主动执行探测器动作: %s", step + 1,
                               decision.get("action_input", {}))
                state["error"] = None
                break
            failure: Optional[str] = None
            policy: Optional[str] = None
            try:
                response = self._invoke_llm_with_rate_retry(messages, step + 1)
                raw_text = message_to_text(response)
                response_meta = getattr(response, "response_metadata", {}) or {}
                metadata = {key: response_meta[key] for key in
                            ("finish_reason", "done_reason", "model_name", "token_usage")
                            if key in response_meta}
                usage = getattr(response, "usage_metadata", None)
                if usage:
                    metadata["usage"] = usage
                LOGGER.info("[Step %s] LLM metadata: %s", step + 1, metadata)
                if metadata.get("finish_reason") == "length" or metadata.get("done_reason") == "length":
                    raise ValueError("模型输出达到长度上限；缩短 thought 并完成 JSON")
                decision = self._parse_llm_json(raw_text)
                self._validate_decision(decision, state.get("history", []), facts, banned_sigs=banned_sigs)
                host_msg = natas_check_host(decision, state)
                if host_msg:
                    raise PolicyRejection(host_msg)
            except PolicyRejection as exc:
                # 策略拒绝是可纠正的：换一个变量即可，不应消耗纠错重试次数、更不能终止整轮。
                policy = str(exc)
                # 通用漂移/卡死提示（引擎通用；规则/检测独立）。在重复/死路时补充更有效的重定向。
                try:
                    _stall = obs_hints.detect_stall(state.get("history"))
                    if _stall and (self._is_repeat_rejection(policy) or _stall):
                        policy = f"{policy}\n{_stall}"
                except Exception:  # noqa: BLE001
                    pass
                LOGGER.warning("[Step %s] 决策被策略拒绝: %s", step + 1, policy)
                # 熔断循环：凡因“重复/已执行/禁发”被拒的动作，本轮加入禁发集合，下次直接拦下。
                if self._is_repeat_rejection(policy) and decision:
                    try:
                        banned_sigs.add(self._action_signature(
                            str(decision.get("action", "")), decision.get("action_input") or {}))
                    except Exception:  # noqa: BLE001
                        pass
            except Exception as exc:  # API/JSON/schema 失败：需要模型重写
                failure = f"{type(exc).__name__}: {exc}"
                LOGGER.warning("[Step %s] 决策尝试 %s 失败: %s", step + 1, turn_attempt, failure)

            attempts = list(state.get("decision_attempts", []))
            attempts.append({"step": step + 1, "attempt": turn_attempt,
                             "metadata": metadata,
                             "error": failure or (f"[policy] {policy}" if policy else None),
                             "policy_rejected": bool(policy),
                             "raw_response": raw_text[:12000],
                             "raw_response_chars": len(raw_text)})
            state["decision_attempts"] = attempts
            save_checkpoint(state["checkpoint_file"], state)

            if failure is None and policy is None:
                state["error"] = None
                break

            if policy is not None:
                if soft_failures < policy_limit:
                    soft_failures += 1
                    feedback = self._policy_feedback(
                        policy,
                        str(decision.get("action", "")),
                        decision.get("action_input"),
                    )
                    if banned_sigs:
                        feedback += "\n本轮已禁发动作：" + ", ".join(sorted(banned_sigs))
                    messages = messages[:2] + [HumanMessage(content=feedback)]
                    continue
                # 兜底：策略拒绝达到上限。若最后仍是要重发的重复动作（禁发项），不要“放行空转”，
                # 先尝试“强制执行业务动作”（方案 A：探测器有确定性动作就执行），否则回退 search_knowledge。
                if self._is_repeat_rejection(policy) or self._signature_banned(decision, banned_sigs):
                    # model_first=True：禁用"强制执行业务动作"，只回退 search_knowledge（让大模型自主）。
                    if getattr(self.config.agent, "model_first", False):
                        fallback = self._search_knowledge_fallback(state)
                        LOGGER.warning("[Step %s] (model_first) 策略拒绝达上限，回退 search_knowledge: %s",
                                       step + 1, fallback.get("action_input", {}))
                        decision = fallback
                    else:
                        forced = self._detector_exec_action(state, facts)
                        if forced is not None:
                            decision = forced
                            LOGGER.warning("[Step %s] 模型卡死，强制执行业务动作: %s", step + 1,
                                           decision.get("action_input", {}))
                        else:
                            fallback = self._search_knowledge_fallback(state)
                            LOGGER.warning("[Step %s] 策略拒绝达上限且仍在重复，强制回退 search_knowledge: %s",
                                           step + 1, fallback.get("action_input", {}))
                            decision = fallback
                else:
                    LOGGER.warning("[Step %s] 策略拒绝已达上限，放行该（非重复）决策", step + 1)
                state["error"] = None
                break

            hard_failures += 1
            if hard_failures > retries:
                state["finished"] = True
                state["error"] = failure
                state["final_answer"] = f"决策失败，已用尽 {retries} 次纠正重试：{failure}。详见 checkpoint 的 decision_attempts。"
                save_checkpoint(state["checkpoint_file"], state)
                return state
            # 自适应：若这次硬失败源于思考有害（超长/JSON 污染/限流），下一轮降级关思考。
            if use_thinking and self._thinking_caused_failure(failure):
                use_thinking = False
                LOGGER.warning("[Step %s] 决策失败疑似因思考模式，已自动降级为 /no_think 重试", step + 1)
            messages = [_system(), HumanMessage(content=self._failure_feedback(failure, raw_text))]

        action = str(decision.get("action", "")).strip()
        action_input = decision.get("action_input") or {}
        if not isinstance(action_input, dict):
            action_input = {"value": action_input}

        item = {
            "step": step + 1,
            "thought": str(decision.get("thought", "")),
            "action": action,
            "action_input": action_input,
            "observation": None,
            "raw_response": raw_text,
            "experiment": decision.get("experiment", {}),
            "response_metadata": metadata,
        }
        history = list(state.get("history", []))
        history.append(item)
        state["history"] = history
        state["step"] = step + 1

        LOGGER.info("[Step %s] Thought: %s", step + 1, item["thought"])
        LOGGER.info("[Step %s] Action: %s %s", step + 1, action, action_input)

        if action == "final_answer":
            state["finished"] = True
            raw = str(decision.get("final_answer") or "")
            new_flags = extract_flags_recursive(raw)
            # 若模型直接提交的是 ROT13/base64 编码的 flag（如 synt{...}），extract_flags_recursive
            # 会解出真实 flag{}；用解出的合法 flag 覆盖最终答案，避免把编码串当答案提交。
            if new_flags:
                raw = str(new_flags[0])
            state["final_answer"] = raw
            state["flag_candidates"] = self._merge_flags(state.get("flag_candidates", []), new_flags)

        save_checkpoint(state["checkpoint_file"], state)
        return state

    def _act_node(self, state: AgentState) -> AgentState:
        """工具执行节点：执行上一轮 LLM 选择的工具，并写入观察。"""
        history = list(state.get("history", []))
        if not history:
            state["finished"] = True
            state["error"] = "无历史动作可执行。"
            save_checkpoint(state["checkpoint_file"], state)
            return state

        last = history[-1]
        action = str(last.get("action", ""))
        action_input = last.get("action_input", {}) or {}
        tool = self.tools.get(action)

        if tool is None:
            result = ToolResult(
                ok=False,
                output="",
                error=f"未知工具: {action}。可用工具: {', '.join(self.tools)}",
            )
        else:
            try:
                if isinstance(tool, RecordKnowledgeTool):
                    result = tool.run_with_context(history[:-1], state["checkpoint_file"], **action_input)
                else:
                    result = tool.run(**action_input)
            except ValidationError as exc:
                result = ToolResult(ok=False, output="", error=f"参数校验失败: {exc}")
            except Exception as exc:  # noqa: BLE001 - 工具异常不能让 Agent 崩溃
                LOGGER.exception("工具执行异常: %s", action)
                result = ToolResult(ok=False, output="", error=f"工具执行异常: {exc}")

        observation = result.to_observation()
        last["observation"] = observation
        last["tool_result"] = result.model_dump()
        if action == "read_skill" and result.ok:
            loaded = dict(state.get("loaded_skills", {}))
            loaded[action_input["name"]] = result.output
            state["loaded_skills"] = dict(list(loaded.items())[-3:])
        history[-1] = last
        state["history"] = history

        new_flags = extract_flags_recursive(observation)
        # 大输出会被 to_observation 截断（如 natas 探测 12712 字符，口令在末尾），
        # flag 可能落在截断区外 → 用完整 result.output 再扫一次（_merge_flags 去重，安全）。
        try:
            if getattr(result, "output", None):
                new_flags += extract_flags_recursive(result.output)
        except Exception:  # noqa: BLE001
            pass
        state["flag_candidates"] = self._merge_flags(state.get("flag_candidates", []), new_flags)

        if getattr(self.config.agent, "facts_enabled", True):
            state["facts"] = build_facts(
                state["history"],
                challenge=state.get("challenge", {}),
                max_steps=int(state.get("max_steps", self.config.agent.max_steps)),
                prior=state.get("prior"),
            )
            active_skills = []
            route_info = state.get("route") or {}
            if route_info.get("skill"):
                active_skills.append(str(route_info["skill"]))
            active_skills.extend((state.get("loaded_skills") or {}).keys())
            active_skills.extend((state.get("playbook") or {}).get("skills") or [])
            state["facts"]["skill_notes"] = run_detectors(state["history"], state["facts"], active_skills)

        LOGGER.info("[Step %s] Observation OK=%s", last.get("step"), result.ok)
        if result.error:
            LOGGER.warning("[Step %s] Tool error: %s", last.get("step"), result.error)
        LOGGER.debug("[Step %s] Observation: %s", last.get("step"), observation)

        if int(state.get("step", 0)) >= int(state.get("max_steps", self.config.agent.max_steps)):
            state["finished"] = True
            state["final_answer"] = state.get("final_answer") or "达到最大步数限制，自动停止。"

        save_checkpoint(state["checkpoint_file"], state)
        return state

    def _route_after_think(self, state: AgentState) -> str:
        """思考后决定是否进入工具节点。"""
        if state.get("finished"):
            return "end"
        history = state.get("history", [])
        if not history:
            return "end"
        action = history[-1].get("action")
        if action == "final_answer":
            return "end"
        return "act"

    def _route_after_act(self, state: AgentState) -> str:
        """行动后决定是否继续思考。"""
        if state.get("finished"):
            return "end"
        return "think"

    @staticmethod
    def _has_repeated_text(text: str) -> bool:
        """Detect long verbatim loops, not ordinary shared terminology."""
        compact = re.sub(r"\s+", "", text)
        if len(compact) < 240:
            return False
        return any(compact.count(compact[i:i + 80]) >= 3
                   for i in range(0, len(compact) - 79, 20))

    @staticmethod
    def _action_signature(action: str, args: Any) -> str:
        """归一化动作签名：忽略 timeout 等非语义字段和空白差异。"""
        return action_signature(action, args)

    @staticmethod
    def _last_change(history: list) -> str:
        for item in reversed(history):
            if item.get("observation") is not None:
                return str((item.get("experiment") or {}).get("change", "")).strip()
        return ""

    @staticmethod
    def _policy_feedback(reason: str, action: str, args: Any) -> str:
        """策略拒绝后的纠正提示：明确“哪条被拒”，而不是只让模型重写 JSON。"""
        brief = json.dumps(args, ensure_ascii=False, sort_keys=True) if isinstance(args, dict) else str(args)
        return (
            f"上一条决策被策略拒绝：{reason}\n"
            f"被拒动作：{action}，参数：{brief[:400]}\n"
            "不要原样重发。请输出新的完整 JSON，并满足：\n"
            "1) 动作或参数至少改变一个变量（换 payload / 换入口 / 换工具），而不是重复上一条；\n"
            "2) experiment.change 非空，且与上一步的 change 不同；\n"
            "3) 如果需要新证据，优先做能产生差异化响应的请求（新 payload、阳性对照），而不是继续扩大扫描范围；\n"
            "4) 若你一时想不到换什么：优先执行提示词顶部“建议下一步（优先执行）”里的动作；若已做过，再换一个不同工具/参数。"
        )

    @staticmethod
    def _is_rate_limit(exc: Exception) -> bool:
        """判定是否为 429 限流（TPM/RPM/too many requests）。"""
        name = type(exc).__name__.lower()
        msg = str(exc).lower()
        return "429" in msg or "rate" in name or "rate limit" in msg or "tpm" in msg \
            or "rpm" in msg or "too many requests" in msg or "quota" in msg

    @staticmethod
    def _thinking_caused_failure(failure: str) -> bool:
        """硬失败是否疑似由“思考模式”导致（应降级 /no_think）。"""
        low = (failure or "").lower()
        return ("长度上限" in low or "length" in low or "未找到 json" in low or "json" in low
                or "429" in low or "tpm" in low or "rate limit" in low)

    @staticmethod
    def _entry_discovery_hint(history) -> str:
        """根路径连续 404 / 无有效页面 ⇒ 通用入口发现：重试 + 探测常见端点 + 读表单。

        覆盖：DASCTF 实例未就绪（404 后拉起）、根路径静态/404 但真实入口在别处。
        不绑定任何题型（命令/SQL/文件包含/登录都可能）。
        """
        reqs = [it for it in (history or [])
                if it.get("action") == "http_request" and it.get("observation") is not None]
        if len(reqs) < 3:
            return ""
        recent = reqs[-4:]
        fours = 0
        useful = 0
        for it in recent:
            md = (it.get("tool_result") or {}).get("metadata") or {}
            st = md.get("status")
            tr = it.get("tool_result")
            out = (tr.get("output") if isinstance(tr, dict) else "") or str(it.get("observation") or "")
            if st in (404, 0):
                fours += 1
            elif out and (len(out) > 300 or "<form" in out or "<pre" in out or "<?php" in out):
                useful += 1
        if fours >= 3 and useful == 0:
            return (
                "[入口] 连续多次请求返回 404 / 无有效页面：可能是实例未就绪或真实入口不在根路径。"
                "请先重试 `GET /` 几次（DASCTF 实例常需几秒拉起）；仍 404 就探测 `check.php`/`login.php`/`index.php`/`home`"
                "并读取表单，确认真实端点与字段后再判断题型；不要在 404 页上盲注。"
            )
        return ""

    @staticmethod
    def _had_exploit(history) -> bool:
        """历史上是否做过“exploit 型”动作：带参数/body 的 http_request，或执行命令/脚本/求解。

        用于 gate 强制收尾：若 flag 只出现在未做任何 exploit 的首页抓取里，视为诱饵。
        """
        for it in (history or []):
            a = it.get("action")
            if a in ("run_command", "run_python", "bypass_lab", "sqlmap_check"):
                return True
            if a == "http_request":
                ai = it.get("action_input") or {}
                url = str(ai.get("url") or "")
                if ai.get("body") or "?" in url:
                    return True
        return False

    @staticmethod
    def _source_comment_hint(history) -> str:
        """首页 HTML 注释暴露源码文件/参数回显 → 直接提示具体下一步。

        小模型常忽略注释线索，直接钻进 cmd/登录 等方向。这是最强的"下一步"：
        1) `<!--source.php-->` → GET 注释里的 .php 拿源码；
        2) 注释含 `$_GET['参数'] + if($参数=='值'){ echo ... }` 回显 → 直接 GET /?参数=值。
        """
        import re as _re
        for item in reversed(list(history or [])):
            out = ""
            tr = item.get("tool_result")
            if isinstance(tr, dict):
                out = str(tr.get("output") or "") or str(item.get("observation") or "")
            # 1) 注释暴露源码文件
            m = _re.search(r"<!--\s*([\w./-]+\.php)\s*-->", out)
            if m:
                path = m.group(1)
                return (
                    f"[入口] 页面注释暴露了源码文件 `{path}`，请先用 http_request/run_command 读取 `/{path}`。"
                    "读到源码后再判断：是否有 whitelist+include(文件包含)、$_REQUEST['file']、flag 文件名等。"
                )
            # 2) 注释含 $_GET[参数] + if($参数=='值') 回显 → 发那个参数值
            cm = _re.search(r"<!--(.*?)-->", out, _re.S)
            if cm:
                body = cm.group(1)
                pm = _re.search(r"\$_GET\['([^']+)'\]", body)
                vm = _re.search(r"==\s*['\"]([^'\"]+)['\"]", body)
                if pm and vm:
                    return (
                        f"[入口] 页面注释暴露了参数回显：`$_GET['{pm.group(1)}']` 且 "
                        f"`if(${pm.group(1)}=='{vm.group(1)}')`。请直接发 `GET /?{pm.group(1)}={vm.group(1)}`"
                        f"（如 `/?cat=dog`），页面会 echo 出 flag。"
                    )
        return ""

    @staticmethod
    def _next_hint(facts: Optional[Dict[str, Any]]) -> str:
        """从技能分析器产物里挑一条“具体可执行”的下一步，作为给小模型的强指令。

        小模型对"你下一步该做什么"的直接指令，比对"已知事实"更会照做；
        把它单独拎到提示词最顶端，减少"首猜重复上一次动作"。
        """
        notes = ((facts or {}).get("skill_notes") or {}).get("notes") or []
        # 优先找带"[入口]"、"[oracle]"、"[load_file]"等明确动作指令的 note
        pref = None
        for note in notes:
            text = str(note)
            if any(m in text for m in ("[入口]", "[oracle]", "[load_file]", "[注入上下文]", "[注入端点]")):
                pref = text
                break
        if pref is None and notes:
            pref = str(notes[0])
        pref = str(pref or "")
        return pref[:600] + ("…" if len(pref) > 600 else "")

    @staticmethod
    def _is_repeat_rejection(policy: str) -> bool:
        """策略拒绝是否属于“重复/已执行/禁发/超上限”类（必须熔断，不能放行）。"""
        return any(k in policy for k in ("已执行", "禁发", "重复", "上限", "已调用"))

    def _detector_exec_action(self, state: Dict[str, Any], facts: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """方案 A：技能探测器给出具体可执行动作（data.exec）且尚未执行 → 返回强制执行的决策。

        仅当模型卡死（策略反复拒绝/重复）时由框架执行探测器的确定性动作，
        替代"重发/继续死磕"。未产生 exec 或已执行过则返回 None（走原回退）。
        """
        data = ((facts or {}).get("skill_notes") or {}).get("data") or {}
        exec_spec = data.get("exec")
        if not isinstance(exec_spec, dict):
            return None
        action = str(exec_spec.get("action", ""))
        if action == "run_command":
            cmd = exec_spec.get("command")
            if not cmd:
                return None
            for it in (state.get("history") or []):
                if it.get("action") == "run_command" and str((it.get("action_input") or {}).get("command", "")) == str(cmd):
                    return None
            return {
                "thought": "反复决策被拒且卡死，按技能探测器的确定性建议强制执行",
                "action": "run_command",
                "action_input": {"command": str(cmd)},
                "experiment": {"hypothesis": "执行确定性探测动作", "evidence": [],
                               "change": "强制执行业务动作", "expected": "解压/读取附件"},
                "final_answer": None,
            }
        if action != "http_request":
            return None
        base = str((state.get("challenge") or {}).get("url", "")).rstrip("/")
        if not base:
            return None
        path = str(exec_spec.get("path", ""))
        body = exec_spec.get("body")
        headers = exec_spec.get("headers") or {}
        action_input: Dict[str, Any] = {"url": base + path, "method": str(exec_spec.get("method", "GET"))}
        if isinstance(headers, dict) and headers:
            action_input["headers"] = {str(k): str(v) for k, v in headers.items()}
        if body:
            action_input["body"] = str(body)
        # 已在历史执行过同 url+body → 不重复
        for it in (state.get("history") or []):
            ai = it.get("action_input") or {}
            if str(ai.get("url", "")) == action_input["url"] and str(ai.get("body", "")) == str(body or ""):
                return None
        return {
            "thought": "反复决策被拒且卡死，按技能探测器的确定性建议强制执行",
            "action": "http_request",
            "action_input": action_input,
            "experiment": {"hypothesis": "执行确定性探测动作", "evidence": [],
                           "change": "强制执行业务动作", "expected": "验证注入点/入口"},
            "final_answer": None,
        }

    def _signature_banned(self, decision: Dict[str, Any], banned_sigs: Optional[set]) -> bool:
        if not banned_sigs:
            return False
        try:
            sig = self._action_signature(str(decision.get("action", "")),
                                         decision.get("action_input") or {})
        except Exception:  # noqa: BLE001
            return False
        return sig in banned_sigs

    def _search_knowledge_fallback(self, state: Dict[str, Any]) -> Dict[str, Any]:
        """策略反复拒绝后强制回退，打破死循环（不只放行/重发）。

        优先 search_knowledge（query 用路由类别+题目描述，绝不塞原始观察）；
        若检索也用尽，则退回重抓目标根路径，配合顶部的“建议下一步”。
        """
        caps = {"search_knowledge": 6}
        caps.update(getattr(self.config.agent, "tool_call_caps", {}) or {})
        hist = state.get("history") or []
        sk_used = sum(1 for it in hist if it.get("action") == "search_knowledge")
        if sk_used >= caps.get("search_knowledge", 6):
            url = str((state.get("challenge") or {}).get("url", ""))
            return {
                "thought": "工具检索与求解已用尽仍无进展，重抓目标根路径，按“建议下一步”执行",
                "action": "http_request",
                "action_input": {"url": url, "method": "GET", "timeout": 10},
                "experiment": {"hypothesis": "回到真实入口重新观察", "evidence": [],
                               "change": "重抓根路径", "expected": "按提示打到真实端点"},
                "final_answer": None,
            }
        route = state.get("route") or {}
        category = str(route.get("category") or "")
        query = str((state.get("challenge") or {}).get("description", ""))
        if category and category != "unknown":
            query = f"{category} CTF 题。{query}"
        return {
            "thought": "反复决策被拒且一直在重复同一动作，改走只读知识检索获取下一步线索",
            "action": "search_knowledge",
            "action_input": {"query": query[:500] or "CTF 注入与绕过"},
            "experiment": {"hypothesis": "用知识库线索打破重复", "evidence": [],
                           "change": "改为检索知识", "expected": "获得下一步建议"},
            "final_answer": None,
        }

    def _invoke_llm_with_rate_retry(self, messages, step: int):
        """调用 LLM，遇到 429 限流时退避重试（不计入致命纠错次数）。"""
        cfg = self.config.agent
        rl_retries = max(1, min(5, int(getattr(cfg, "rate_limit_retries", 3))))
        backoff = max(1.0, float(getattr(cfg, "rate_limit_backoff", 15.0)))
        for attempt in range(rl_retries + 1):
            try:
                return self.llm.invoke(messages)
            except Exception as exc:  # noqa: BLE001
                if not self._is_rate_limit(exc):
                    raise
                if attempt >= rl_retries:
                    LOGGER.error("[Step %s] 限流重试 %s 次仍失败: %s", step, rl_retries, exc)
                    raise
                wait = backoff * (attempt + 1)
                LOGGER.warning("[Step %s] 限流(429) %s，%.0fs 后重试（%s/%s）", step, exc, wait, attempt + 1, rl_retries)
                time.sleep(wait)
        raise RuntimeError("unreachable")

    @staticmethod
    def _failure_feedback(failure: str, raw_text: str) -> str:
        """硬失败（JSON/结构/长度）后的纠正提示：给出出错位置附近的片段。"""
        marker = ""
        for token in ("line", "column", "char"):
            if token in failure:
                marker = "错误位置见上；"
                break
        if "长度上限" in failure or "length" in failure:
            extra = ("上次输出在思考阶段用满了输出预算。现在**不要思考**，只输出一行完整 JSON，"
                     "必须同时包含 action 与 action_input，例如："
                     '{"thought":"一句话","action":"run_command","action_input":{"command":"..."},'
                     '"experiment":{"change":"本轮变量"},"final_answer":null}')
        else:
            extra = "请重新输出**单个**完整 JSON 对象，不要 Markdown 代码块、不要解释、不要在 JSON 后再写文字；thought 保持简短。"
        return (
            f"上次输出无效：{failure[:400]}。{marker}"
            f"上一条原始输出（截断）：{raw_text[:300]}\n{extra}"
        )

    def _validate_decision(self, decision: Dict[str, Any], history: list,
                           facts: Optional[Dict[str, Any]] = None,
                           banned_sigs: Optional[set] = None) -> None:
        thought = decision.get("thought")
        if not isinstance(thought, str):
            raise ValueError("thought 必须是字符串")
        if self._has_repeated_text(thought):
            # 重复文字属于“原地打转”，让模型换个说法重新决策，而不是终止整轮。
            raise PolicyRejection("检测到重复推理文字；回到证据并选择新的验证方法")
        limit = getattr(self.config.agent, "thought_max_chars", 500)
        if len(thought) > limit:
            # 推理过长只是在浪费输出额度，截断即可，没必要让整轮失败。
            LOGGER.warning("thought 超长（%s > %s），已截断", len(thought), limit)
            decision["thought"] = thought[:limit] + "…"
        action = decision.get("action")
        if not isinstance(action, str) or action not in {*self.tools, "final_answer"}:
            raise ValueError("action 必须是可用工具名称或 final_answer")
        args = decision.get("action_input")
        # 模型偶尔把 action_input 写成 JSON 字符串（或 final_answer 时写说明文字）；
        # 能解析就解析，final_answer 的 action_input 本身无意义，按空对象处理。
        if isinstance(args, str):
            text = args.strip()
            parsed = None
            if text.startswith("{"):
                try:
                    parsed = json.loads(text)
                except ValueError:
                    parsed = None
            if isinstance(parsed, dict):
                args = parsed
            elif action == "final_answer":
                args = {}
            else:
                raise ValueError("action_input 必须是对象（或 JSON 对象字符串）")
        if args is None and action == "final_answer":
            args = {}
        if not isinstance(args, dict):
            raise ValueError("action_input 必须是对象")
        decision["action_input"] = args
        if "experiment" in decision and not isinstance(decision["experiment"], dict):
            raise ValueError("experiment 必须是对象")
        if action == "final_answer":
            if not isinstance(decision.get("final_answer"), str) or not decision["final_answer"].strip():
                raise ValueError("结束时必须提供非空 final_answer")
            return
        self.tools[action].args_schema(**args)

        # 0) 本轮已被禁止的动作（刚因重复被拒，禁发以熔断循环）。
        if banned_sigs:
            sig = self._action_signature(action, args)
            if sig in banned_sigs:
                raise PolicyRejection(
                    "该动作刚因重复被拒并已在本轮禁发；请换一个**未执行过**的动作或至少改变一个参数，不要重发。"
                )
        # 0) 通用工具调用次数上限：任何“本地/不产生目标证据”的工具反复空转到上限即拒绝。
        #    防小模型死循环（bypass_lab/dirsearch/sqlmap/strings_search/read_skill 等）。
        tool_caps = {
            "bypass_lab": 3,
            "dirsearch_scan": 2,
            "sqlmap_check": 2,
            "strings_search": 3,
            "read_skill": 6,
            "search_knowledge": 6,
        }
        tool_caps.update(getattr(self.config.agent, "tool_call_caps", {}) or {})
        if action in tool_caps:
            used = sum(1 for it in (history or []) if it.get("action") == action)
            if used >= tool_caps[action]:
                raise PolicyRejection(
                    f"{action} 已调用 {used} 次（上限 {tool_caps[action]}）：反复调用但未产生新的目标响应，说明在空转。"
                    "请改用能产生新响应的动作（http_request/run_command，换 payload、入口或字段），"
                    "或先读取真实表单/源码确定正确注入端点。"
                )

        # 1) 最近窗口内不允许重复同一动作 + 同一参数（含跨步骤的交替重复）。
        #    只读/幂等工具（技能、bypass_lab、知识检索）重复执行无害，不做限制。
        window = max(1, int(getattr(self.config.agent, "repeat_window", 8)))
        if action not in REPEAT_SAFE_TOOLS:
            signature = self._action_signature(action, args)
            for previous in reversed(list(history)[-window:]):
                if previous.get("observation") is None:
                    continue
                if self._action_signature(str(previous.get("action", "")),
                                           previous.get("action_input") or {}) == signature:
                    raise PolicyRejection(
                        f"该动作在最近 {window} 步内已执行并记录过观察；请改变一个变量、换假设或换验证方法"
                    )

        # 2) 已穷尽尝试：本次或此前运行里已经试过且响应未变的组合，原样重发没有意义。
        exhausted = {entry.get("sig") for entry in ((facts or {}).get("exhausted") or []) if entry.get("sig")}
        if action not in REPEAT_SAFE_TOOLS and self._action_signature(action, args) in exhausted:
            raise PolicyRejection(
                "该动作（含参数）在本次或此前的运行中已执行且响应未变；原样重发不会产生新证据。"
                "请改变 payload、入口或字段，或改用新假设。"
            )

        # 3) 停滞保护：响应长期完全不变时，禁止继续扩大扫描范围，并强制更换本轮变量。
        facts = facts or {}
        threshold = max(2, int(getattr(self.config.agent, "stagnation_threshold", 4)))
        streak = int(facts.get("stale_steps", 0))
        if streak >= threshold:
            blocked = set(getattr(self.config.agent, "stagnant_blocked_tools", ()) or ())
            if action in blocked:
                raise PolicyRejection(
                    f"最近连续 {streak} 步响应完全相同，已进入停滞：{action} 属于“扩大扫描范围”的动作，"
                    "当前被禁用。请改用能验证新假设的动作（例如用 bypass_lab 求解 payload 后发请求，"
                    "或先做一次阳性对照）。"
                )
            change = str((decision.get("experiment") or {}).get("change", "")).strip()
            if not change:
                raise PolicyRejection(
                    f"最近连续 {streak} 步响应相同，experiment.change 不能为空：必须说明本轮改变了哪个变量"
                )
            if change == self._last_change(history):
                raise PolicyRejection(
                    "本轮 experiment.change 与上一步相同，无法产生新证据；请更换假设类别或变量"
                )

    @staticmethod
    def _parse_llm_json(text: str) -> Dict[str, Any]:
        """从 LLM 输出中提取 JSON。

        一些模型会误加 Markdown 代码块，这里做容错提取。
        """
        text = text.strip()
        if text.startswith("```"):
            text = re.sub(r"^```(?:json)?", "", text, flags=re.IGNORECASE).strip()
            text = re.sub(r"```$", "", text).strip()

        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            match = re.search(r"\{.*\}", text, flags=re.DOTALL)
            if not match:
                raise ValueError("未找到 JSON 对象。") from None
            data = json.loads(match.group(0))

        if not isinstance(data, dict):
            raise ValueError("LLM 输出不是 JSON 对象。")
        return data

    @staticmethod
    def _merge_flags(old_flags: Any, new_flags: Any) -> list[str]:
        """合并去重 Flag 候选。"""
        merged = []
        for flag in list(old_flags or []) + list(new_flags or []):
            if flag not in merged:
                merged.append(flag)
        return merged
