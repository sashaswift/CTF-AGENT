"""Natas 专属逻辑（与通用 react_agent 解耦）。

- ``setup``：按题目描述开 natas 模式 / 排除集 / Basic Auth（幂等，每步可调）。
- ``natas_probe_exec``：一次性"源码/目录/robots/Referer"探测；命令模板存于
  ``knowledge/natas_probe.json``（数据与代码分离，模型跑偏时框架从知识直接读并执行）。
- ``cookie_exec``：页面出现 "Cookies are protected with XOR" 时，一次性执行
  "已知明文推密钥 → 伪造 showpassword" 的确定性脚本（模板存于
  ``knowledge/natas_cookie_exec.json``）。弱模型常把 PHP 紧凑 JSON 写成带空格、
  或拿密文全长当密钥，这一步避免它在实现细节上空转。
- ``check_host``：natas 域漂移拦截（只允许 ``*.natas.labs.overthewire.org``），返回拒绝原因文本。
- ``auth_hint`` / ``auth_failure``：凭据预检。Natas 口令固定 32 位；若题目给的口令
  长度异常或目标连续返回 401，直接给出"凭据无效"结论并停止（继续扫目录/注入不会成功）。

只对 natas 类题目生效，其它题全部返回空/无操作。
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from utils.auth import basic_auth_creds, clear_basic_auth, set_basic_auth
from utils.facts import clean_text
from utils.flag import (collect_natas_passwords, is_natas_challenge,
                        set_natas_known, set_natas_mode)

_NATAS_PROBE_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_probe.json"
_NATAS_COOKIE_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_cookie_exec.json"
_NATAS_UPLOAD_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_upload_exec.json"
_NATAS_BLIND_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_blind_exec.json"
_NATAS_TIME_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_time_blind_exec.json"
_NATAS_SESS_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_session_brute_exec.json"
_NATAS_HEX_SESS_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_hex_session_brute_exec.json"
_NATAS_POISON_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_session_poison_exec.json"
_NATAS_COLOC_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_colocated_session_exec.json"
_NATAS_REVELIO_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_revelio_exec.json"
_NATAS_ILOVEYOU_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_passwd_iloveyou_exec.json"
_NATAS_STRCMP_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_strcmp_exec.json"
_NATAS_LPOISON_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_log_poison_exec.json"
_NATAS_OBJINJ_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_object_injection_exec.json"
_NATAS_TRUNC_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_truncation_exec.json"
_NATAS_CBC_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_cbc_splice_exec.json"
_NATAS_PERL_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_perl_pipe_exec.json"
_NATAS_QUOTE_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_quote_list_exec.json"
_NATAS_ARGV_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_argv_upload_exec.json"
_NATAS_GP_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_getpassword_exec.json"
_NATAS_PHARINJ_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_phar_object_injection_exec.json"
_NATAS_JPEGUPLOAD_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_jpeg_upload_exec.json"
_NATAS_CMD_FILE = Path(__file__).resolve().parents[1] / "knowledge" / "natas_cmd_exec.json"
_NATAS_HOST_SUFFIX = ".natas.labs.overthewire.org"
_XOR_COOKIE_RE = re.compile(
    r"(?i)cookies?\s+(?:are\s+)?protected\s+with\s+xor|xor_encrypt\s*\(")
_MULTIPART_FORM_RE = re.compile(r"(?i)enctype=[\"']?multipart/form-data")
_UPLOADED_FIELD_RE = re.compile(r"(?i)name=[\"']?uploadedfile")
# natas15 一类：只有 username 的 Check existence 表单；必须排除带 password 输入的登录关（natas14）
_BLIND_ORACLE_RE = re.compile(r"(?i)check existence")
_BLIND_USERNAME_INPUT_RE = re.compile(r"(?i)<input[^>]*name=[\"']?username")
_BLIND_PASSWORD_INPUT_RE = re.compile(r"(?i)<input[^>]*name=[\"']?password")
_COOKIE_EXEC_MARKER = "NATAS_COOKIE_EXEC"
_UPLOAD_EXEC_MARKER = "NATAS_UPLOAD_EXEC"
_BLIND_EXEC_MARKER = "NATAS_BLIND_EXEC"
_TIME_EXEC_MARKER = "NATAS_TIME_BLIND_EXEC"
_SESS_EXEC_MARKER = "NATAS_SESSION_BRUTE_EXEC"
_HEX_SESS_EXEC_MARKER = "NATAS_HEX_SESSION_BRUTE_EXEC"
_POISON_EXEC_MARKER = "NATAS_SESSION_POISON_EXEC"
_COLOC_EXEC_MARKER = "NATAS_COLOCATED_SESSION_EXEC"
_REVELIO_EXEC_MARKER = "NATAS_REVELIO_EXEC"
_ILOVEYOU_EXEC_MARKER = "NATAS_PASSWD_ILOVEYOU_EXEC"
_STRCMP_EXEC_MARKER = "NATAS_STRCMP_EXEC"
_LPOISON_EXEC_MARKER = "NATAS_LOG_POISON_EXEC"
_OBJINJ_EXEC_MARKER = "NATAS_OBJECT_INJECTION_EXEC"
_TRUNC_EXEC_MARKER = "NATAS_TRUNCATION_EXEC"
_CBC_EXEC_MARKER = "NATAS_CBC_SPLICE_EXEC"
_PERL_EXEC_MARKER = "NATAS_PERL_PIPE_EXEC"
_QUOTE_EXEC_MARKER = "NATAS_QUOTE_LIST_EXEC"
_ARGV_EXEC_MARKER = "NATAS_ARGV_UPLOAD_EXEC"
_GP_EXEC_MARKER = "NATAS_GETPASSWORD_EXEC"
_PHARINJ_EXEC_MARKER = "NATAS_PHAR_OBJECT_INJECTION_EXEC"
_JPEGUPLOAD_EXEC_MARKER = "NATAS_JPEG_UPLOAD_EXEC"
_SESS_MAXID_RE = re.compile(r"(?i)maxid\s*=\s*(\d+)")
_SESS_PHPSESSID_RE = re.compile(r"(?i)PHPSESSID")
_HEX_SESS_BIN2HEX_RE = re.compile(r"(?i)bin2hex")
_POISON_SESSION_FILE_RE = re.compile(r"(?i)mysess_")
_POISON_SESSION_PARSE_RE = re.compile(r"(?i)explode|session_save_path")
_COLOCATED_RE = re.compile(r"(?i)colocated")
_EXPERIMENTER_RE = re.compile(r"(?i)experimenter")
_REVELIO_RE = re.compile(r"(?i)revelio")
_ILOVEYOU_STRSTR_RE = re.compile(r"(?i)strstr")
_ILOVEYOU_RE = re.compile(r"(?i)iloveyou")
_STRCMP_RE = re.compile(r"(?i)strcmp")
_PASSWD_RE = re.compile(r"(?i)passwd")
_LPOISON_SAFEINCLUDE_RE = re.compile(r"(?i)safeinclude")
_LPOISON_LOG_RE = re.compile(r"(?i)logs/natas25_")
_OBJINJ_LOGGER_RE = re.compile(r"(?i)Logger")
_OBJINJ_UNSERIALIZE_RE = re.compile(r"(?i)unserialize")
_TRUNC_VARCHAR_RE = re.compile(r"(?i)varchar\s*\(\s*64\s*\)")
_TRUNC_SUBSTR_RE = re.compile(r"(?i)substr")
_CBC_QUERY_FORM_RE = re.compile(r"(?i)name=[\"']?query")
_CBC_SEARCH_RE = re.compile(r"(?i)search\.php")
_PERL_INDEXPL_RE = re.compile(r"(?i)index\.pl")
_PERL_FILE_FORM_RE = re.compile(r"(?i)name=[\"']?file")
_QUOTE_DBI_RE = re.compile(r"(?i)DBI")
_QUOTE_FN_RE = re.compile(r"(?i)quote")
_ARGV_CSV_RE = re.compile(r"(?i)CSV2HTML")
_ARGV_FILE_INPUT_RE = re.compile(r"(?i)name=[\"']?file")
_GP_BINARY_RE = re.compile(r"(?i)binary|code exec")
_PHARINJ_EXECUTOR_RE = re.compile(r"(?i)Executor")
_PHARINJ_MD5_RE = re.compile(r"(?i)md5_file")
_PHARINJ_UPLOADED_RE = re.compile(r"(?i)uploadedfile")
_EXIF_IMAGETYPE_RE = re.compile(r"(?i)exif_imagetype")
_CMD_EXEC_MARKER = "NATAS_CMD_EXEC"
_CMD_PASSTHRU_RE = re.compile(r"(?i)passthru")
_CMD_DICTIONARY_RE = re.compile(r"(?i)dictionary\.txt")
_CMD_NEEDLE_RE = re.compile(r"(?i)name=[\"']?needle")
_USER_PASS_RE = re.compile(
    r"用户\s*(?:是|为|[:：])?\s*([A-Za-z0-9_-]+)[^。；;\n]{0,40}?"
    r"(?:password|密码|口令)\s*(?:是|为|[:：])?\s*([!-~]{32})", re.I)
# natas0 的描述是 "已知natas0的用户和密码都是natas0"，密码=用户= natas0（5 位）
_NATAS0_DESC_RE = re.compile(r"(?i)natas0[^\d]{0,20}密码\s*(?:都是|是|为)?\s*natas0")


def setup(challenge: Optional[Dict[str, Any]]) -> bool:
    """按描述设置 natas 模式/排除集/Basic Auth，返回是否 natas。"""
    desc = str((challenge or {}).get("description", ""))
    on = is_natas_challenge(desc)
    set_natas_mode(on)
    set_natas_known(collect_natas_passwords(desc) if on else [])
    if on:
        m = _USER_PASS_RE.search(desc)
        if m:
            set_basic_auth(m.group(1), m.group(2))
        elif _NATAS0_DESC_RE.search(desc):
            # natas0 特例：题目描述 "natas0的用户和密码都是natas0"，密码=用户=natas0（非 32 位）
            set_basic_auth("natas0", "natas0")
        else:
            clear_basic_auth()
    else:
        clear_basic_auth()
    return on


def is_active(state: Dict[str, Any]) -> bool:
    return is_natas_challenge(str((state.get("challenge") or {}).get("description", "")))


_PROBE_HEADER_RE = re.compile(r"(?m)^(==[A-Z][^=\n]*==)\s*$")
_PROBE_KEEP_HEADERS = {"==ROOT==", "==INDEX-SOURCE=="}


def clean_probe_text(text: str) -> str:
    """去掉 natas 一键探针的合成段落，只保留首页与源码。

    探针会主动请求 /files、/robots、?file=、LFI/CMDI 等，输出里自然带
    ``404``/``file=`` 等字样；这些若参与知识触发，会把文件包含、入口发现
    等无关条目顶到前面（natas15 就被 ``?file=`` 误导过）。
    """
    text = str(text or "")
    if "==ROOT==" not in text and "==INDEX-SOURCE==" not in text:
        return text
    parts = _PROBE_HEADER_RE.split(text)
    if len(parts) < 3:
        return text
    kept = [parts[0]]
    for index in range(1, len(parts), 2):
        header = parts[index]
        body = parts[index + 1] if index + 1 < len(parts) else ""
        if header in _PROBE_KEEP_HEADERS:
            kept.append(header + "\n" + body)
    return "".join(kept)


def _load_probe_command() -> str:
    try:
        data = json.load(open(_NATAS_PROBE_FILE, encoding="utf-8"))
        return str(data.get("command") or "")
    except Exception:  # noqa: BLE001
        return ""


def natas_probe_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Natas 一次性探测：拉首页/目录/robots/Referer 找下一关口令（命令从知识 JSON 读）。"""
    if not is_active(state) or state.get("flag_candidates"):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/")
    if not creds or not base:
        return None
    # 已探过 /files 或 /robots.txt（http_request URL 或 run_command 命令）→ 不重复
    for it in (state.get("history") or []):
        ai = it.get("action_input") or {}
        blob = f"{str(ai.get('url', ''))} {str(ai.get('command', ''))}"
        if "/files" in blob or "/robots.txt" in blob:
            return None
    u, pw = creds
    cmd = (_load_probe_command()
           .replace("{BASE}", base).replace("{USER}", u).replace("{PASSWORD}", pw))
    if not cmd:
        return None
    return {
        "thought": "Natas：批量源码/目录/robots/Referer 探测找下一关口令",
        "action": "run_command",
        "action_input": {"command": cmd},
        "experiment": {"hypothesis": "Natas 口令在源码/目录/robots/Referer", "evidence": [],
                       "change": "强制源码/目录/robots/Referer 探测", "expected": "找到 natas<N+1>: 口令"},
        "final_answer": None,
    }


def _load_cookie_code() -> str:
    try:
        data = json.load(open(_NATAS_COOKIE_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _history_contains(state: Dict[str, Any], pattern: "re.Pattern[str]") -> bool:
    """历史里是否已有含该线索的目标响应（只扫 tool_result 全文，避免漏掉被截断的观察）。"""
    for item in (state.get("history") or []):
        result = item.get("tool_result") or {}
        text = str(result.get("output") or "") if isinstance(result, dict) else ""
        text = text or str(item.get("observation") or "")
        if text and pattern.search(text):
            return True
    return False


def _history_match(state: Dict[str, Any], pattern: "re.Pattern[str]") -> Optional[re.Match]:
    for item in (state.get("history") or []):
        result = item.get("tool_result") or {}
        text = str(result.get("output") or "") if isinstance(result, dict) else ""
        text = text or str(item.get("observation") or "")
        if not text:
            continue
        # 源码页是 HTML 高亮：去掉 span/实体后再匹配，否则会把颜色 #007700 当成数字
        match = pattern.search(clean_text(text))
        if match:
            return match
    return None


def _cookie_exec_done(state: Dict[str, Any]) -> bool:
    for item in (state.get("history") or []):
        ai = item.get("action_input") or {}
        blob = f"{ai.get('code') or ''} {ai.get('command') or ''}"
        if _COOKIE_EXEC_MARKER in blob:
            return True
    return False


def cookie_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """页面提示 Cookie 为 XOR 加密时，执行一次确定性的"推密钥→伪造"验证。

    只在 natas 模式、观察到 XOR cookie 线索、且从未执行过时触发；密钥由服务器
    当前下发的 cookie 现场推导，不写死任何 key/口令。非 natas 或其它题型返回 None。
    """
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _cookie_exec_done(state) or not _history_contains(state, _XOR_COOKIE_RE):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX):
        return None
    code = _load_cookie_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1]))
    return {
        "thought": "页面提示 Cookie 使用 XOR 加密：先执行一次确定性验证（已知明文推密钥 → 伪造 showpassword=yes），再按结果继续",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 30},
        "experiment": {"hypothesis": "XOR cookie 的密钥可由服务器下发的已知明文推出",
                       "evidence": ["观察出现 Cookies are protected with XOR"],
                       "change": "执行确定性 XOR cookie 验证",
                       "expected": "页面返回下一关口令"},
        "final_answer": None,
    }


def _load_upload_code() -> str:
    try:
        data = json.load(open(_NATAS_UPLOAD_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_blind_code() -> str:
    try:
        data = json.load(open(_NATAS_BLIND_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_time_code() -> str:
    try:
        data = json.load(open(_NATAS_TIME_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_sess_code() -> str:
    try:
        data = json.load(open(_NATAS_SESS_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_hex_sess_code() -> str:
    try:
        data = json.load(open(_NATAS_HEX_SESS_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_poison_code() -> str:
    try:
        data = json.load(open(_NATAS_POISON_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_coloc_code() -> str:
    try:
        data = json.load(open(_NATAS_COLOC_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_revelio_code() -> str:
    try:
        data = json.load(open(_NATAS_REVELIO_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_iloveyou_code() -> str:
    try:
        data = json.load(open(_NATAS_ILOVEYOU_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_strcmp_code() -> str:
    try:
        data = json.load(open(_NATAS_STRCMP_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_lpoison_code() -> str:
    try:
        data = json.load(open(_NATAS_LPOISON_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_objinj_code() -> str:
    try:
        data = json.load(open(_NATAS_OBJINJ_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_trunc_code() -> str:
    try:
        data = json.load(open(_NATAS_TRUNC_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_cbc_code() -> str:
    try:
        data = json.load(open(_NATAS_CBC_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_perl_code() -> str:
    try:
        data = json.load(open(_NATAS_PERL_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_quote_code() -> str:
    try:
        data = json.load(open(_NATAS_QUOTE_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_argv_code() -> str:
    try:
        data = json.load(open(_NATAS_ARGV_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_gp_code() -> str:
    try:
        data = json.load(open(_NATAS_GP_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_pharinj_code() -> str:
    try:
        data = json.load(open(_NATAS_PHARINJ_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_jpegupload_code() -> str:
    try:
        data = json.load(open(_NATAS_JPEGUPLOAD_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _load_cmd_code() -> str:
    try:
        data = json.load(open(_NATAS_CMD_FILE, encoding="utf-8"))
        return str(data.get("code") or "")
    except Exception:  # noqa: BLE001
        return ""


def _marker_done(state: Dict[str, Any], marker: str) -> bool:
    for item in (state.get("history") or []):
        ai = item.get("action_input") or {}
        blob = f"{ai.get('code') or ''} {ai.get('command') or ''}"
        if marker in blob:
            return True
    return False


def _natas_level(state: Dict[str, Any]) -> Optional[int]:
    base = str((state.get("challenge") or {}).get("url", ""))
    desc = str((state.get("challenge") or {}).get("description", ""))
    match = re.search(r"natas(\d+)", (urlparse(base).hostname or ""), re.IGNORECASE)
    if not match:
        match = re.search(r"natas(\d+)", desc, re.IGNORECASE)
    return int(match.group(1)) if match else None


def natas_level(state: Dict[str, Any]) -> Optional[int]:
    """当前关卡号（供知识库做关卡隔离）；非 natas 题返回 None。"""
    return _natas_level(state) if is_active(state) else None


def upload_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """页面有 multipart 上传表单（隐藏 filename）时，执行一次确定性上传。

    弱模型常手搓 multipart（boundary 不匹配 ⇒ PHP 收不到 $_FILES）或猜
    upload/<名字> 路径；这里直接按表单上传 PHP payload 并访问响应里的随机路径。
    只在 natas 模式、观察到上传表单、从未执行且 host 属于 natas 域时触发。
    """
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _UPLOAD_EXEC_MARKER):
        return None
    if not (_history_contains(state, _MULTIPART_FORM_RE)
            and _history_contains(state, _UPLOADED_FIELD_RE)):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    # 这个上传兜底只适用于 natas12；natas33 等其它 multipart 页面是别的题，避免误触发
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 12:
        return None
    code = _load_upload_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1])
                .replace("__NEXT__", str(level + 1)))
    return {
        "thought": "页面是 multipart 上传表单：先执行一次确定性上传（隐藏 filename 改 .php → 上传 → 访问响应路径），再按结果继续",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 30},
        "experiment": {"hypothesis": "隐藏 filename 决定保存扩展名，可上传 .php 并执行",
                       "evidence": ["观察含 multipart 上传表单与 uploadedfile 字段"],
                       "change": "执行确定性上传验证",
                       "expected": "upload/<随机>.php 返回下一关口令"},
        "final_answer": None,
    }


def blind_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas15 一类 exists-oracle 盲注：执行一次确定性二分提取。

    只在 natas 模式、观察到 `This user exists / doesn't exist`、
    源码只查 `$_REQUEST["username"]`（同时查 password 的登录关不算）、
    从未执行且 host 属于 natas 域时触发。目标用户名 = 当前关卡 + 1。
    """
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _BLIND_EXEC_MARKER):
        return None
    if not _history_contains(state, _BLIND_ORACLE_RE):
        return None
    if not _history_contains(state, _BLIND_USERNAME_INPUT_RE):
        return None
    if _history_contains(state, _BLIND_PASSWORD_INPUT_RE):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    # 这个 exists-oracle 只适用于 natas15；natas17 的 echo 被注释掉，必须走时间盲注
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 15:
        return None
    code = _load_blind_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1])
                .replace("__TARGET__", f"natas{level + 1}"))
    return {
        "thought": "页面只有 exists / doesn't exist 的 1 bit 反馈：执行一次确定性二分（Session 复用 + 300s），一次性提取 32 位口令",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "natas15 只有 username 的 exists oracle，可用 substr(password,N,1) 二分",
                       "evidence": ["页面出现 This user exists / doesn't exist"],
                       "change": "执行确定性盲注提取",
                       "expected": "输出 32 位下一关口令"},
        "final_answer": None,
    }


def time_blind_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas17 时间盲注：页面把 exists 回显注释掉，只能用 SLEEP 判真假。

    只在 natas17、只有 username 表单、从未执行且 host 属于 natas 域时触发。
    """
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _TIME_EXEC_MARKER):
        return None
    if not _history_contains(state, _BLIND_USERNAME_INPUT_RE):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 17:
        return None
    code = _load_time_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1])
                .replace("__TARGET__", f"natas{level + 1}"))
    return {
        "thought": "页面无回显（exists echo 被注释）：执行一次时间盲注（IF(...,SLEEP(1),0) + Session + 300s），一次性提取 32 位口令",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "natas17 只有时间差可用，可用 IF(ASCII(substr(password,N,1))>mid,SLEEP(1),0) 二分",
                       "evidence": ["源码 exists echo 被注释，无回显"],
                       "change": "执行确定性时间盲注",
                       "expected": "输出 32 位下一关口令"},
        "final_answer": None,
    }


def session_brute_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas18 会话爆破：登录校验被禁用，遍历 PHPSESSID 1..maxid 找 admin。

    只在 natas18、源码出现 `maxid = N`、响应出现 PHPSESSID、从未执行时触发。
    """
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _SESS_EXEC_MARKER):
        return None
    maxid_match = _history_match(state, _SESS_MAXID_RE)
    if not maxid_match:
        return None
    if not _history_contains(state, _SESS_PHPSESSID_RE):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 18:
        return None
    code = _load_sess_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1])
                .replace("__MAXID__", str(int(maxid_match.group(1)))))
    return {
        "thought": "源码 maxid 会话 ID 可枚举：执行一次 PHPSESSID 1..maxid 爆破（Session + 300s），找 admin 会话",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "natas18 的 admin 会话 ID 在 1..maxid 内，可枚举",
                       "evidence": ["源码 maxid + PHPSESSID"],
                       "change": "执行确定性会话爆破",
                       "expected": "输出 natas19 口令"},
        "final_answer": None,
    }


def hex_session_brute_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas19：session id = bin2hex("<id>-<user>")，遍历 id 拼 admin 的 hex 会话。"""
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _HEX_SESS_EXEC_MARKER):
        return None
    maxid_match = _history_match(state, _SESS_MAXID_RE)
    if not maxid_match:
        return None
    if not (_history_contains(state, _HEX_SESS_BIN2HEX_RE)
            and _history_contains(state, _SESS_PHPSESSID_RE)):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 19:
        return None
    code = _load_hex_sess_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1])
                .replace("__MAXID__", str(int(maxid_match.group(1)))))
    return {
        "thought": "源码 session id = bin2hex(\"<id>-<user>\")：执行一次 1..maxid 的 admin hex 会话爆破（Session + 300s）",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "natas19 的 admin session id 是 hex(\"<id>-admin\")，id 在 1..maxid",
                       "evidence": ["源码 bin2hex + PHPSESSID"],
                       "change": "执行确定性 hex 会话爆破",
                       "expected": "输出 natas20 口令"},
        "final_answer": None,
    }


def session_poison_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas20：session 文件按换行切分 key/value，注入 name=foo\\nadmin 1 伪造 admin。"""
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _POISON_EXEC_MARKER):
        return None
    if not (_history_contains(state, _POISON_SESSION_FILE_RE)
            and _history_contains(state, _POISON_SESSION_PARSE_RE)):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 20:
        return None
    code = _load_poison_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1]))
    return {
        "thought": "源码 session 文件按换行切分 key/value：执行一次 name=foo\\nadmin 1 会话投毒（Session + 300s）",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "natas20 的 myread 按 \\n 和空格切分 session 文件，注入 admin 1 即可变 admin",
                       "evidence": ["源码 mysess_ + $_SESSION[name]"],
                       "change": "执行确定性会话投毒",
                       "expected": "输出 natas21 口令"},
        "final_answer": None,
    }


def colocated_session_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas21 共站会话注入：主站与 experimenter 共享 session，注入 admin=1 成 admin。"""
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _COLOC_EXEC_MARKER):
        return None
    if not (_history_contains(state, _COLOCATED_RE)
            and _history_contains(state, _EXPERIMENTER_RE)):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 21:
        return None
    code = _load_coloc_code()
    if not code:
        return None
    scheme = (urlparse(base).scheme or "http")
    exp_host = host.replace(f"natas{level}.", f"natas{level}-experimenter.")
    exp = f"{scheme}://{exp_host}/index.php"
    code = (code.replace("__BASE__", base)
                .replace("__EXPERIMENTER__", exp)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1]))
    return {
        "thought": "主站与 experimenter 共站共享 session：执行一次 experimenter 注入 admin=1（同一 PHPSESSID）后访问主站",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "natas21 共站 experimenter 可写共享 session，注入 admin=1 即成 admin",
                       "evidence": ["页面含 colocated + experimenter"],
                       "change": "执行确定性共站会话注入",
                       "expected": "输出 natas22 口令"},
        "final_answer": None,
    }


def revelio_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas22：?revelio 打印下一关口令；header(Location) 不 exit，直接读 302 body。"""
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _REVELIO_EXEC_MARKER):
        return None
    if not _history_contains(state, _REVELIO_RE):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 22:
        return None
    code = _load_revelio_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1]))
    return {
        "thought": "源码 ?revelio 打印下一关口令，且 header(Location:/) 没有 exit：执行一次不跟随 302 的 GET 读 body",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "natas22 的 ?revelio 在 302 后仍输出 body，直接读即可",
                       "evidence": ["源码含 revelio"],
                       "change": "执行确定性 revelio 读取",
                       "expected": "输出 natas23 口令"},
        "final_answer": None,
    }


def passwd_iloveyou_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas23：passwd 需含 iloveyou 且数值 >10；用 11iloveyou 绕过。"""
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _ILOVEYOU_EXEC_MARKER):
        return None
    if not (_history_contains(state, _ILOVEYOU_STRSTR_RE)
            and _history_contains(state, _ILOVEYOU_RE)):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 23:
        return None
    code = _load_iloveyou_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1]))
    return {
        "thought": "源码 strstr(passwd,'iloveyou') && passwd>10：执行一次 GET ?passwd=11iloveyou 拿下一关口令",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "11iloveyou 同时满足含 iloveyou 且数值>10",
                       "evidence": ["源码 strstr + iloveyou + passwd>10"],
                       "change": "执行确定性 passwd 提交",
                       "expected": "输出 natas24 口令"},
        "final_answer": None,
    }


def strcmp_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas24：!strcmp(passwd, secret)；传数组 passwd[]=x 使 strcmp 返回 null。"""
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _STRCMP_EXEC_MARKER):
        return None
    if not (_history_contains(state, _STRCMP_RE)
            and _history_contains(state, _PASSWD_RE)):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 24:
        return None
    code = _load_strcmp_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1]))
    return {
        "thought": "源码 !strcmp(passwd,secret)：传数组 passwd[]=x 使 strcmp 返回 null，!null 为真",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "strcmp(array, string) 返回 null，!null==true 绕过",
                       "evidence": ["源码 strcmp + passwd"],
                       "change": "执行确定性 strcmp 绕过",
                       "expected": "输出 natas25 口令"},
        "final_answer": None,
    }


def log_poison_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas25：UA 注入 PHP + LFI(....//) 包含日志，执行 system 读 natas26。"""
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _LPOISON_EXEC_MARKER):
        return None
    if not (_history_contains(state, _LPOISON_SAFEINCLUDE_RE)
            and _history_contains(state, _LPOISON_LOG_RE)):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 25:
        return None
    code = _load_lpoison_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1]))
    return {
        "thought": "safeinclude 挡 ../ 但挡不掉 ....//，UA 会写进 logs/natas25_<sid>.log：执行一次 UA 注入 + LFI 日志包含 RCE 读 natas26",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "UA 注入 PHP 后 LFI 包含日志可执行 system",
                       "evidence": ["源码 safeinclude + logs/natas25_"],
                       "change": "执行确定性日志投毒 RCE",
                       "expected": "输出 natas26 口令"},
        "final_answer": None,
    }


def object_injection_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas26：drawing cookie 反序列化 Logger，__destruct 写 webshell 到 img/ 后执行读 natas27。"""
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _OBJINJ_EXEC_MARKER):
        return None
    if not (_history_contains(state, _OBJINJ_LOGGER_RE)
            and _history_contains(state, _OBJINJ_UNSERIALIZE_RE)):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 26:
        return None
    code = _load_objinj_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1]))
    return {
        "thought": "drawing cookie 反序列化（unserialize Logger）：注入 __destruct 写 webshell 到 img/，访问执行读 natas27",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "unserialize Logger 可控制 logFile/exitMsg 写 shell",
                       "evidence": ["源码 class Logger + unserialize"],
                       "change": "执行确定性对象注入 RCE",
                       "expected": "输出 natas27 口令"},
        "final_answer": None,
    }


def truncation_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas27：varchar(64) 用户名截断 + MySQL 忽略尾随空格，dumpData(trim) 泄露 natas28。"""
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _TRUNC_EXEC_MARKER):
        return None
    if not (_history_contains(state, _TRUNC_VARCHAR_RE)
            and _history_contains(state, _TRUNC_SUBSTR_RE)):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 27:
        return None
    code = _load_trunc_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1])
                .replace("__TARGET__", f"natas{level + 1}"))
    return {
        "thought": "createUser 用 substr(0,64)，MySQL 忽略尾随空格：创建 natas28+57空格 用户后登录触发 dumpData(trim) 泄露 natas28 口令",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "varchar(64) 截断 + 尾随空格比较可绕过，dumpData(trim) 返回 natas28 行",
                       "evidence": ["源码 varchar(64) + substr + trim"],
                       "change": "执行确定性用户名截断攻击",
                       "expected": "输出 natas28 口令"},
        "final_answer": None,
    }


def cbc_splice_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas28：AES-CBC 加密 query，引号被转义；块拼接绕过并 UNION SELECT 读 natas29。"""
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _CBC_EXEC_MARKER):
        return None
    if not (_history_contains(state, _CBC_QUERY_FORM_RE)
            or _history_contains(state, _CBC_SEARCH_RE)):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 28:
        return None
    code = _load_cbc_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1]))
    return {
        "thought": "query 被 AES-CBC 加密且引号被转义：执行一次块拼接注入（前3块占位 + UNION SELECT 密文块），读 natas29 口令",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "CBC 块拼接可绕过 addslashes 转义实现 SQL 注入",
                       "evidence": ["joke 数据库 query 加密 + search.php"],
                       "change": "执行确定性 CBC 块拼接注入",
                       "expected": "输出 natas29 口令"},
        "final_answer": None,
    }


def perl_pipe_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas29：index.pl file 参数 Perl open() 管道注入（|cmd%00）读 natas30。"""
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _PERL_EXEC_MARKER):
        return None
    if not (_history_contains(state, _PERL_INDEXPL_RE)
            and _history_contains(state, _PERL_FILE_FORM_RE)):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 29:
        return None
    code = _load_perl_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1])
                .replace("__TARGET__", f"natas{level + 1}"))
    return {
        "thought": "index.pl 的 file 参数进 Perl open()：执行一次 |cat ...%00 管道注入（nat$(:)as 绕过过滤）读 natas30 口令",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "Perl open($fh,\"|CMD\") 把 file 当命令管道，%00 截断可 RCE 读 natas30",
                       "evidence": ["index.pl + name=file"],
                       "change": "执行确定性 Perl 管道注入",
                       "expected": "输出 natas30 口令"},
        "final_answer": None,
    }


def quote_list_injection_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas30：Perl DBI quote() 传数组 + SQL_INTEGER 返回不加引号，SQL 注入读 natas31。"""
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _QUOTE_EXEC_MARKER):
        return None
    if not (_history_contains(state, _QUOTE_DBI_RE)
            and _history_contains(state, _QUOTE_FN_RE)):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 30:
        return None
    code = _load_quote_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1])
                .replace("__TARGET__", f"natas{level + 1}"))
    return {
        "thought": "password 经 DBI quote() 但传数组 password[]=[payload, 4] 使 quote 返回不加引号：执行一次 SQL 注入读 natas31 口令",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "DBI->quote($v, SQL_INTEGER) 在列表上下文返回不加引号的值，可注入 or 1",
                       "evidence": ["源码 DBI->quote + param(password)"],
                       "change": "执行确定性 quote 列表注入",
                       "expected": "输出 natas31 口令"},
        "final_answer": None,
    }


def argv_upload_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas31：上传 file=ARGV + URL @ARGV 管道命令，Perl <ARGV> 读 natas32。"""
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _ARGV_EXEC_MARKER):
        return None
    if not (_history_contains(state, _ARGV_CSV_RE)
            and _history_contains(state, _ARGV_FILE_INPUT_RE)):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 31:
        return None
    code = _load_argv_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1])
                .replace("__TARGET__", f"natas{level + 1}"))
    return {
        "thought": "while(<$file>) 用 param('file')，上传 file=ARGV 使 <> 读 @ARGV：执行一次 URL @ARGV 管道命令读 natas32 口令",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "CGI file 上传 + param('file')='ARGV' 触发 Perl 的 <> 读取 @ARGV 中命令",
                       "evidence": ["CSV2HTML + name=file + while(<$file>)"],
                       "change": "执行确定性 ARGV 管道注入",
                       "expected": "输出 natas32 口令"},
        "final_answer": None,
    }


def getpassword_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas32：ARGV 文件句柄注入执行 webroot SUID getpassword 读 natas33。"""
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _GP_EXEC_MARKER):
        return None
    if not (_history_contains(state, _ARGV_CSV_RE)
            and _history_contains(state, _ARGV_FILE_INPUT_RE)
            and _history_contains(state, _GP_BINARY_RE)):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 32:
        return None
    code = _load_gp_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1]))
    return {
        "thought": "同 natas31 的 ARGV 漏洞，但需执行 webroot 的 SUID getpassword：执行一次 ./getpassword 读 natas33 口令",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "ARGV 文件句柄注入可执行 webroot 二进制 getpassword",
                       "evidence": ["CSV2HTML + name=file + binary/code exec"],
                       "change": "执行确定性 getpassword RCE",
                       "expected": "输出 natas33 口令"},
        "final_answer": None,
    }


def phar_object_injection_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas33：上传 rce.php + PHP 构造 test.phar + phar:// 触发反序列化读 natas34。"""
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _PHARINJ_EXEC_MARKER):
        return None
    if not (_history_contains(state, _PHARINJ_EXECUTOR_RE)
            and _history_contains(state, _PHARINJ_MD5_RE)
            and _history_contains(state, _PHARINJ_UPLOADED_RE)):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 33:
        return None
    code = _load_pharinj_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1])
                .replace("__TARGET__", f"natas{level + 1}"))
    return {
        "thought": "Executor __destruct 校验 md5_file($filename)==signature 后 passthru(php $filename)：用 php 构造 test.phar 的 metadata 注入 Executor，phar:// 触发执行 rce.php 读 natas34 口令",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "phar 元数据反序列化可注入 Executor 绕过 md5 校验并执行上传的 php",
                       "evidence": ["源码 Executor + md5_file + uploadedfile"],
                       "change": "执行确定性 PHAR 对象注入",
                       "expected": "输出 natas34 口令"},
        "final_answer": None,
    }


def jpeg_upload_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas13：覆盖 filename=.php + 图片魔数过 exif_imagetype，访问 upload/<rand>.php 读 natas14。"""
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _JPEGUPLOAD_EXEC_MARKER):
        return None
    if not (_history_contains(state, _EXIF_IMAGETYPE_RE)
            and _history_contains(state, _PHARINJ_UPLOADED_RE)):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or level != 13:
        return None
    code = _load_jpegupload_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1])
                .replace("__TARGET__", f"natas{level + 1}"))
    return {
        "thought": "上传校验用 exif_imagetype（任何图片魔数都过）且按 POST filename 扩展名保存：执行一次 GIF 魔数 + PHP 木马、filename=.php 上传，访问 upload/<rand>.php 读 natas14 口令",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "GIF89a 魔数可通过 exif_imagetype，filename=.php 保存为可执行 php",
                       "evidence": ["源码 exif_imagetype + uploadedfile"],
                       "change": "执行确定性图片魔数上传",
                       "expected": "输出 natas14 口令"},
        "final_answer": None,
    }


def cmd_exec(state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """natas16 一类命令注入：过滤 ;|&`'\" 时，用 $()+换行 if 做布尔 oracle。

    只在 natas 模式、源码出现 passthru + dictionary.txt + needle 表单、
    从未执行且 host 属于 natas 域时触发。
    """
    if not is_active(state) or state.get("flag_candidates"):
        return None
    if _marker_done(state, _CMD_EXEC_MARKER):
        return None
    if not (_history_contains(state, _CMD_PASSTHRU_RE)
            and _history_contains(state, _CMD_DICTIONARY_RE)
            and _history_contains(state, _CMD_NEEDLE_RE)):
        return None
    creds = basic_auth_creds()
    base = str((state.get("challenge") or {}).get("url", "")).rstrip("/") + "/"
    host = (urlparse(base).hostname or "").lower()
    level = _natas_level(state)
    if not creds or not host.endswith(_NATAS_HOST_SUFFIX) or not level:
        return None
    code = _load_cmd_code()
    if not code:
        return None
    code = (code.replace("__BASE__", base)
                .replace("__USER__", creds[0])
                .replace("__PASSWORD__", creds[1])
                .replace("__NEXT__", str(level + 1)))
    return {
        "thought": "页面是 passthru(grep) 命令注入且过滤 ;|&`'\"：执行一次 $()+换行 if 的布尔 oracle（Session + 300s）提取下一关口令",
        "action": "run_python",
        "action_input": {"code": code, "timeout": 300},
        "experiment": {"hypothesis": "过滤只挡 ;|&`'\"，$() 内可用换行 if 构造布尔 oracle",
                       "evidence": ["源码出现 passthru + dictionary.txt + needle"],
                       "change": "执行确定性命令注入提取",
                       "expected": "输出 32 位下一关口令"},
        "final_answer": None,
    }


def _auth_stats(state: Dict[str, Any]) -> tuple[int, bool]:
    """统计"命中目标的 401 次数"与"是否已成功拿到 200/页面"。"""
    fails = 0
    ok = False
    for item in (state.get("history") or []):
        if item.get("action") not in ("http_request", "run_command"):
            continue
        result = item.get("tool_result") or {}
        meta = result.get("metadata") or {}
        status = meta.get("status")
        text = str(result.get("output") or item.get("observation") or "")
        if status == 401 or re.search(r"\b401\b|Unauthorized", text[:2000]):
            fails += 1
        elif status == 200 or re.search(r"<h1>natas|200 OK", text[:2000]):
            ok = True
    return fails, ok


def auth_hint(state: Dict[str, Any]) -> str:
    """提示词顶部的凭据提示（不改决策）：口令长度异常 / 已出现 401 时说清方向。"""
    if not is_active(state):
        return ""
    creds = basic_auth_creds()
    fails, ok = _auth_stats(state)
    if ok:
        return ""
    notes = []
    if not creds:
        notes.append(
            "未从题目描述解析到 natas 的 user/password（password 可能含 ~ 等符号，或不是 32 位）；"
            "不要自行编造 Authorization 头。")
    elif len(creds[1]) != 32:
        notes.append(
            f"题目提供的 password 长度为 {len(creds[1])}，而 Natas 口令固定 32 位，疑似被截断；"
            "先核对题目输入，不要用这个口令去扫目录/注入。")
    if fails:
        notes.append(f"已有 {fails} 次请求返回 401：这是 Basic Auth 凭据问题，不是目录/注入问题。")
    return " ".join(notes)


def auth_failure(state: Dict[str, Any], threshold: int = 3) -> Optional[str]:
    """连续 401 且从未成功：返回终止说明；否则 None。

    Natas 是单一 Basic Auth，凭据错时任何路径都只会 401。此时继续扫目录/注入/
    伪造 cookie 不可能成功，早停比烧完 20 步更有价值。非 natas 题恒为 None。
    """
    if not is_active(state):
        return None
    fails, ok = _auth_stats(state)
    if ok or fails < threshold:
        return None
    creds = basic_auth_creds()
    length_note = ""
    if creds is None:
        length_note = ("未从题目描述解析到 Basic Auth 凭据"
                       "（password 可能含 ~ 等符号，或不是 32 位）。")
    elif len(creds[1]) != 32:
        length_note = (f"题目提供的 password 长度为 {len(creds[1])}，"
                       f"Natas 口令通常为 32 位，疑似被截断或抄错。")
    return (f"目标连续 {fails} 次返回 401 Unauthorized：Basic Auth 凭据被拒绝。"
            f"{length_note}"
            "继续扫描目录、注入或伪造 cookie 都不会成功；请核对题目里的 password 后重跑。")


def check_host(decision: Dict[str, Any], state: Dict[str, Any]) -> Optional[str]:
    """natas 域漂移检查：返回拒绝原因文本；合法则 None。"""
    if not is_active(state) or decision.get("action") != "http_request":
        return None
    url = str((decision.get("action_input") or {}).get("url", ""))
    host = (urlparse(url).hostname or "").lower()
    if host and not host.endswith(_NATAS_HOST_SUFFIX):
        return (f"Natas 题只在 *.natas.labs.overthewire.org 上操作；{host} 不是 natas 子域，"
                "回目标主机 natas<N>.natas.labs.overthewire.org 继续（密码都在该主机路径下）")
    return None
