"""LLM 后端适配。"""

from __future__ import annotations

from typing import Any, Dict


def resolve_extra_body(llm_config: Any) -> Dict[str, Any]:
    """计算传给底层 OpenAI 兼容接口的 extra_body（用于思考模式等）。

    规则：
    - 用户显式给了 ``llm.extra_body`` 就直接用它；
    - ``llm.thinking=true`` 时按模型自动补思考字段（用户的 extra_body 优先覆盖）。
    """
    extra = dict(getattr(llm_config, "extra_body", None) or {})
    if getattr(llm_config, "thinking", False):
        model = str(getattr(llm_config, "model", "")).lower()
        if "qwen" in model:
            # SiliconFlow 的 Qwen3 思考模式：chat_template_kwargs.enable_thinking
            extra.setdefault("chat_template_kwargs", {}).setdefault("enable_thinking", True)
        else:
            extra.setdefault("thinking", True)
    return extra


def build_llm(llm_config: Any):
    """根据配置创建 LangChain ChatModel。

    支持：
    - openai：OpenAI API
    - deepseek：OpenAI 兼容接口
    - ollama：本地 Ollama
    """
    provider = llm_config.provider.lower().strip()
    if provider == "ollama":
        from langchain_ollama import ChatOllama

        return ChatOllama(
            model=llm_config.model,
            base_url=llm_config.api_base or "http://localhost:11434",
            temperature=llm_config.temperature,
            num_predict=getattr(llm_config, "max_tokens", 2048),
        )

    if provider in {"openai", "deepseek"}:
        from langchain_openai import ChatOpenAI

        if not llm_config.api_key:
            raise ValueError(f"provider={provider} 需要在 config.json 中设置 llm.api_key。")
        kwargs = {
            "model": llm_config.model,
            "api_key": llm_config.api_key,
            "temperature": llm_config.temperature,
            "timeout": llm_config.timeout,
            "max_retries": llm_config.max_retries,
            "max_tokens": getattr(llm_config, "max_tokens", 2048),
        }
        if llm_config.api_base:
            kwargs["base_url"] = llm_config.api_base
        extra_body = resolve_extra_body(llm_config)
        if extra_body:
            kwargs["extra_body"] = extra_body
        # 强制 JSON 输出：小模型按 json_object 生成，避免“未找到 JSON 对象”这类解析失败。
        # 用 model_kwargs 而非顶层 response_format=，避免 langchain 的
        # "response_format is not default parameter" 警告与版本兼容问题。
        if getattr(llm_config, "json_mode", False):
            kwargs["model_kwargs"] = {"response_format": {"type": "json_object"}}
        return ChatOpenAI(**kwargs)

    raise ValueError(f"未知 LLM provider: {llm_config.provider}")


def message_to_text(message: Any) -> str:
    """兼容不同 LangChain 消息对象。"""
    content = getattr(message, "content", message)
    if isinstance(content, str):
        return content
    return str(content)

