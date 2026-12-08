"""Basic Auth 运行上下文（仅 Natas 等明确提供 user:pass 的题目使用）。

模块全局，按题目描述设置；其它题不设置 → http_request 不加头、零影响。
"""

from __future__ import annotations

import base64

_basic_auth: tuple[str, str] | None = None  # (user, password)


def set_basic_auth(user: str, password: str) -> None:
    global _basic_auth
    _basic_auth = (str(user), str(password))


def clear_basic_auth() -> None:
    global _basic_auth
    _basic_auth = None


def basic_auth_header() -> str | None:
    """返回 `Basic base64(user:pass)`；未设置则 None。"""
    if not _basic_auth:
        return None
    raw = f"{_basic_auth[0]}:{_basic_auth[1]}"
    return "Basic " + base64.b64encode(raw.encode("utf-8")).decode("ascii")


def basic_auth_creds() -> tuple[str, str] | None:
    """返回明文 (user, password)；未设置则 None（供 curl -u 等）。"""
    return _basic_auth
