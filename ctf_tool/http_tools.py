"""HTTP observations with status and timing from the configured executor network."""
import base64
import json
from typing import Any

from pydantic import BaseModel, Field

from ctf_tool.base import CtfBaseTool, ToolResult
from utils.auth import basic_auth_header
from utils.executor import BaseExecutor


class HttpArgs(BaseModel):
    url: str = Field(description="授权靶场的完整 HTTP(S) URL")
    method: str = Field(default="GET", pattern="^(GET|POST|HEAD|OPTIONS)$")
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    timeout: int = Field(default=15, ge=1, le=60)


class HttpRequestTool(CtfBaseTool):
    name = "http_request"
    description = "在配置的执行环境请求 Web 靶场；记录状态码、响应头、正文长度/摘要、耗时。支持 Cookie 和 POST。HTTP 4xx/5xx 也是有效观察，不代表漏洞成立。"
    args_schema = HttpArgs

    def __init__(self, executor: BaseExecutor):
        self.executor = executor

    def run(self, **kwargs: Any) -> ToolResult:
        args = self.args_schema(**kwargs)
        if not args.url.lower().startswith(("http://", "https://")):
            return ToolResult(ok=False, error="仅支持 HTTP(S)")
        # Natas 等题目：若配置了 Basic Auth，**强制覆盖**请求里的 Authorization 头。
        # 框架从题目描述拿到正确密码，模型常自己写错/幻觉一个密码（曾导致 401）；
        # 因此 basic_auth 已配置时一律用它覆盖模型的头。
        auth_hdr = basic_auth_header()
        if auth_hdr:
            args.headers = {**args.headers, "Authorization": auth_hdr}
        payload = base64.b64encode(json.dumps(args.model_dump()).encode()).decode()
        script = '''import base64, hashlib, json, time, urllib.request, urllib.error, urllib.parse
a = json.loads(base64.b64decode("PAYLOAD"))
u = a["url"]
method = a["method"]
body = a["body"]
data = None
# GET 请求带 body：服务器的 GET 处理会忽略 body，参数必须进 URL query。
# 把小模型常犯的“把表单参数放 body”合并进 URL（通用兜底）。
if method == "GET" and body:
    # 若 body 已带前导 ?（如 "?inject=..."），剥掉再拼，避免 ? 被编码成 %3F。
    q = body.lstrip("?")
    sep = "&" if "?" in u else "?"
    if "=" in q:
        parts = []
        for pair in q.split("&"):
            if "=" in pair:
                k, v = pair.split("=", 1)
                parts.append(urllib.parse.quote(k, safe="") + "=" + urllib.parse.quote(v, safe=""))
            else:
                parts.append(urllib.parse.quote(pair, safe=""))
        u = u + sep + "&".join(parts)
    else:
        u = u + sep + q
    body = None
req = urllib.request.Request(u, data=body.encode() if body is not None else None,
                             headers=a["headers"], method=method)
start = time.monotonic()
try:
    try:
        response = urllib.request.urlopen(req, timeout=a["timeout"])
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        data = response.read(1048577)
        limited = len(data) > 1048576
        data = data[:1048576]
        print(json.dumps({"ok": True, "output": data[:12000].decode("utf-8", errors="replace"),
            "metadata": {"status": response.code, "headers": dict(response.headers),
              "final_url": response.geturl(), "elapsed_seconds": round(time.monotonic()-start, 3),
              "body_bytes_read": len(data), "body_sha256": hashlib.sha256(data).hexdigest(),
              "read_limit_reached": limited, "display_truncated": len(data)>12000}}, ensure_ascii=True))
except Exception as exc:
    print(json.dumps({"ok": False, "error": str(exc),
        "metadata": {"elapsed_seconds": round(time.monotonic()-start, 3)}}))
'''.replace("PAYLOAD", payload)
        encoded = base64.b64encode(script.encode()).decode()
        result = self.executor.run(
            f"python3 -c \"import base64;exec(base64.b64decode('{encoded}'))\"",
            timeout=args.timeout + 10,
        )
        if result.exit_code:
            return ToolResult(ok=False, output=result.output, error=result.error,
                              metadata={"exit_code": result.exit_code})
        try:
            observation = ToolResult(**json.loads(result.output))
            observation.metadata["exit_code"] = result.exit_code
            return observation
        except (ValueError, TypeError) as exc:
            return ToolResult(ok=False, error=f"HTTP 结果无法解析: {exc}", output=result.output)
