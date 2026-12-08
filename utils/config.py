"""配置加载与数据模型。"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict


@dataclass
class LlmConfig:
    provider: str = "ollama"
    model: str = "llama3.1"
    api_key: str = ""
    api_base: str = "http://localhost:11434"
    temperature: float = 0.1
    timeout: int = 120
    max_retries: int = 2
    max_tokens: int = 8192
    # 思考/推理模式（OpenAI 兼容 API）。true 时按模型自动生成 extra_body；
    # 也可用 extra_body 直接给底层请求加任意字段（如 {"chat_template_kwargs": {"enable_thinking": true}}）。
    thinking: bool = False
    # 强制 JSON 输出（OpenAI 兼容的 response_format={"type":"json_object"}）。小模型强烈建议开。
    json_mode: bool = False
    extra_body: dict = None  # 由 load_config 归一化为 dict，避免可变默认值


@dataclass
class ExecutorConfig:
    type: str = "docker"
    container_name: str = "ctf-target"
    workdir: str = "/work"
    default_timeout: int = 120
    ssh_host: str = ""
    ssh_user: str = ""
    ssh_port: int = 22
    ssh_key_path: str = ""


@dataclass
class AgentConfig:
    max_steps: int = 40
    checkpoint_dir: str = "checkpoints"
    log_dir: str = "logs"
    debug: bool = False
    decision_retries: int = 2
    policy_retries: int = 2
    thought_max_chars: int = 500
    knowledge_dir: str = "knowledge"
    knowledge_enabled: bool = True
    # P0：事实板与动作守卫
    facts_enabled: bool = True
    facts_max_chars: int = 2400
    history_limit: int = 12
    repeat_window: int = 8
    stagnation_threshold: int = 4
    stagnant_blocked_tools: tuple = ("dirsearch_scan", "nmap_scan", "sqlmap_check")
    # 跨运行历史：resume 或同靶场重跑时载入此前尝试，避免重复
    prior_runs: int = 3
    resume_extension: int = 20
    # flag 前缀（大小写不敏感）；空表示用 utils.flag.DEFAULT_PREFIXES
    flag_prefixes: tuple = ()
    # model_first：True 时让大模型自主跑，禁用确定性 exec（探测器/natas 探测/策略循环强制动作），
    # 最大化灵活性；默认 False（确定性优先）。仅推荐强模型开启。
    model_first: bool = False
    # —— 小模型 / 限流适配 ——
    # 决策调用是否用思考模式（false 时注入 /no_think，省 TPM、减少 JSON 被长推理污染）
    decision_use_thinking: bool = True
    # 429 限流时的重试次数与基础退避秒数（不算致命“纠错重试”）
    rate_limit_retries: int = 3
    rate_limit_backoff: float = 15.0
    # 通用“工具调用次数上限”：任何反复空转的工具调用到上限即拒绝（防小模型死循环）。
    # 覆盖默认值；空 dict/未给键 用内置默认。如 {"bypass_lab": 3, "dirsearch_scan": 2}。
    tool_call_caps: dict = field(default_factory=dict)


@dataclass
class CtfdConfig:
    enabled: bool = False
    api_url: str = ""
    api_token: str = ""
    validate_ssl: bool = True


@dataclass
class AppConfig:
    llm: LlmConfig
    executor: ExecutorConfig
    agent: AgentConfig
    ctfd: CtfdConfig
    raw: Dict[str, Any]


def _section(data: Dict[str, Any], name: str) -> Dict[str, Any]:
    value = data.get(name, {})
    return value if isinstance(value, dict) else {}


def load_config(path: str = "config.json") -> AppConfig:
    """从 JSON 文件加载配置。"""
    config_path = Path(path)
    if not config_path.exists():
        raise FileNotFoundError(
            f"配置文件不存在: {path}。请复制 config_template.json 为 config.json 后修改。"
        )

    data = json.loads(config_path.read_text(encoding="utf-8"))
    llm = LlmConfig(**{**LlmConfig().__dict__, **_section(data, "llm")})
    # extra_body 用 None 占位，加载后归一化为空 dict；JSON 里给对象即可
    if llm.extra_body is None:
        llm.extra_body = {}
    elif not isinstance(llm.extra_body, dict):
        raise ValueError("config.json 的 llm.extra_body 必须是对象")
    executor = ExecutorConfig(**{**ExecutorConfig().__dict__, **_section(data, "executor")})
    agent = AgentConfig(**{**AgentConfig().__dict__, **_section(data, "agent")})
    ctfd = CtfdConfig(**{**CtfdConfig().__dict__, **_section(data, "ctfd")})
    return AppConfig(llm=llm, executor=executor, agent=agent, ctfd=ctfd, raw=data)
