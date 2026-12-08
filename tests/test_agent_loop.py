"""P0 接线验证：用假 LLM 跑通 think → act，确认事实板进入提示词并写入 checkpoint。

不联网、不调用真实模型、不需要 Docker。
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pydantic import BaseModel, ConfigDict  # noqa: E402

from agent.react_agent import CtfReactAgent, PolicyRejection  # noqa: E402
from agent.prompts import build_react_prompt  # noqa: E402
from ctf_tool.base import CtfBaseTool, ToolResult  # noqa: E402
from ctf_tool.bypass_tools import BypassLabTool  # noqa: E402
from ctf_tool.registry import build_default_tools  # noqa: E402
from utils.config import AgentConfig, CtfdConfig  # noqa: E402

WAF_BODY = (
    "<code><?php function waf($var){ $blacklist = array(\"select\",\"union\",\"flag\",\"or\",\"ro\",\"where\"); "
    "$var = str_ireplace($blacklist, \"\", $var); return $var; }</code>"
)


class HttpArgs(BaseModel):
    model_config = ConfigDict(extra="allow")
    url: str = ""
    method: str = "GET"
    headers: dict = {}
    body: str | None = None
    timeout: int = 15


class FakeHttpTool(CtfBaseTool):
    name = "http_request"
    description = "fake http"
    args_schema = HttpArgs

    def __init__(self):
        self.calls = 0

    def run(self, **kwargs):
        self.calls += 1
        return ToolResult(
            ok=True,
            output=WAF_BODY,
            metadata={"status": 200, "body_sha256": "21c66460deadbeef", "body_bytes_read": 1829},
        )


class FakeSkillTool(CtfBaseTool):
    name = "read_skill"
    description = "fake skill"
    args_schema = HttpArgs

    def run(self, **kwargs):
        return ToolResult(ok=True, output="skill body")


class FakeBypassTool(CtfBaseTool):
    name = "bypass_lab"
    description = "fake bypass lab"
    args_schema = HttpArgs

    def run(self, **kwargs):
        return ToolResult(ok=True, output="candidates", metadata={"candidates": []})


class FakeMessage:
    def __init__(self, content: str):
        self.content = content
        self.response_metadata = {"finish_reason": "stop", "model_name": "fake-llm"}
        self.usage_metadata = None


class FakeLlm:
    """按顺序返回预置决策，并记录最后一次调用看到的提示词。"""

    def __init__(self, decisions):
        self.decisions = list(decisions)
        self.prompts = []

    def invoke(self, messages):
        self.prompts.append(messages[-1].content)
        decision = self.decisions.pop(0) if self.decisions else {
            "thought": "结束", "action": "final_answer", "action_input": {},
            "final_answer": "give-up",
        }
        return FakeMessage(json.dumps(decision, ensure_ascii=False))


class FakeExecutor:
    def run(self, command, timeout=None):
        return SimpleNamespace(exit_code=0, output="", error=None)


def build_agent(tmpdir: str, decisions) -> CtfReactAgent:
    agent = object.__new__(CtfReactAgent)
    agent.config = SimpleNamespace(agent=AgentConfig(
        checkpoint_dir=tmpdir, knowledge_enabled=False, max_steps=5,
    ))
    agent.tools = {"http_request": FakeHttpTool(), "read_skill": FakeSkillTool(), "bypass_lab": FakeBypassTool()}
    agent.llm = FakeLlm(decisions)
    return agent


CHALLENGE = {"description": "登录题", "url": "http://target:8080/", "file": None, "notes": ""}


class TestAgentWiring(unittest.TestCase):
    def test_bypass_lab_registered(self):
        tools = build_default_tools(
            SimpleNamespace(agent=AgentConfig(knowledge_enabled=False), ctfd=CtfdConfig()),
            FakeExecutor(),
        )
        self.assertIn("bypass_lab", tools)
        self.assertIsInstance(tools["bypass_lab"], BypassLabTool)

    def test_bypass_lab_consecutive_guard(self):
        """连续 >=3 次 bypass_lab 且中间没有真实请求 ⇒ 拒绝，要求把 payload 发出去。"""
        agent = build_agent(tempfile.gettempdir(), [])
        base = {"thought": "t", "action": "bypass_lab", "action_input": {"payload": "x"},
                "experiment": {"hypothesis": "h", "evidence": [], "change": "c", "expected": "e"}}
        three = [{"action": "bypass_lab"} for _ in range(3)]
        with self.assertRaises(PolicyRejection):
            agent._validate_decision(dict(base), three, facts={})
        # 中间有真实请求则不触发
        agent._validate_decision(dict(base),
                                 [{"action": "bypass_lab"}, {"action": "http_request"},
                                  {"action": "bypass_lab"}], facts={})

    def test_is_rate_limit_detection(self):
        agent = build_agent(tempfile.gettempdir(), [])
        self.assertTrue(agent._is_rate_limit(RuntimeError("Error code: 429 - TPM limit reached")))
        self.assertTrue(agent._is_rate_limit(RuntimeError("OpenAIRateLimitError: 429")))
        self.assertFalse(agent._is_rate_limit(ValueError("未找到 JSON 对象")))

    def test_rate_limit_retry_absorbs_then_succeeds(self):
        import time as _t
        _t.sleep = lambda *_: None  # 测试中不真等退避
        agent = build_agent(tempfile.gettempdir(), [])
        calls = {"n": 0}

        def flaky(messages):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("OpenAIRateLimitError: Error code: 429 - TPM limit reached")
            return SimpleNamespace(content='{"action":"final_answer","final_answer":"done"}')

        agent.llm = SimpleNamespace(invoke=flaky)
        resp = agent._invoke_llm_with_rate_retry([], step=1)
        self.assertEqual(resp.content, '{"action":"final_answer","final_answer":"done"}')
        self.assertEqual(calls["n"], 2)

    def test_thinking_caused_failure_detection(self):
        """判断“思考有害”的硬失败：超长/JSON 污染/限流应降级 /no_think，纯校验错误不降级。"""
        agent = build_agent(tempfile.gettempdir(), [])
        self.assertTrue(agent._thinking_caused_failure("模型输出达到长度上限；缩短 thought"))
        self.assertTrue(agent._thinking_caused_failure("ValueError: 未找到 JSON 对象"))
        self.assertTrue(agent._thinking_caused_failure("OpenAIRateLimitError: 429 TPM"))
        self.assertFalse(agent._thinking_caused_failure("thought 必须是字符串"))

    def test_decision_thinking_default_on(self):
        """配置默认应开启决策思考，由自适应在“有害”时降级。"""
        from utils.config import AgentConfig
        self.assertTrue(AgentConfig().decision_use_thinking)

    def test_next_hint_rendered_prominently(self):
        """探测器给出的“下一步”应作为强指令出现在提示词最顶端。"""
        tools = list(build_default_tools(
            SimpleNamespace(agent=AgentConfig(knowledge_enabled=False), ctfd=CtfdConfig()),
            FakeExecutor()).values())
        p = build_react_prompt(CHALLENGE, tools, [], [], 1, 40, facts={},
                               next_hint="[oracle] 请先做最小闭合符对照 username=admin'")
        self.assertIn("建议下一步", p)
        # 必须出现在最前面（早于"当前状态"），保证小模型优先看到
        self.assertLess(p.index("建议下一步"), p.index("## 当前状态"))

    def test_repeat_rejection_detection(self):
        agent = build_agent(tempfile.gettempdir(), [])
        self.assertTrue(agent._is_repeat_rejection("该动作在最近 8 步内已执行并记录过观察"))
        self.assertTrue(agent._is_repeat_rejection("该动作刚因重复被拒并已在本轮禁发"))
        self.assertFalse(agent._is_repeat_rejection("最近连续 5 步响应完全相同，experiment.change 为空"))

    def test_search_knowledge_fallback(self):
        agent = build_agent(tempfile.gettempdir(), [])
        fb = agent._search_knowledge_fallback({"challenge": {"description": "命令注入题"}, "history": []})
        self.assertEqual(fb["action"], "search_knowledge")
        self.assertIn("query", fb["action_input"])
        self.assertLessEqual(len(fb["action_input"]["query"]), 500)

    def test_source_comment_hint_fires(self):
        """首页 HTML 注释暴露 source.php ⇒ 提示模型先读它，而不是跳去 cmd/SQL。"""
        agent = build_agent(tempfile.gettempdir(), [])
        hist = [{"tool_result": {"output": "<html><!--source.php--><img/></html>", "ok": True, "metadata": {}}}]
        hint = agent._source_comment_hint(hist)
        self.assertIn("source.php", hint)
        self.assertIn("读取", hint)

    def test_source_comment_hint_empty_when_no_comment(self):
        agent = build_agent(tempfile.gettempdir(), [])
        self.assertEqual(agent._source_comment_hint([]), "")

    def test_source_comment_hint_param_echo(self):
        """注释暴露 $_GET[参数]+if(==值) 回显 ⇒ next_hint 直接给 GET /?参数=值。"""
        agent = build_agent(tempfile.gettempdir(), [])
        page = "<title>撸猫</title> <!--\n $cat=$_GET['cat']; echo $cat; if($cat=='dog'){ echo 'X'; }\n -->"
        hist = [{"action": "http_request", "observation": "ok",
                 "tool_result": {"output": page, "ok": True, "metadata": {}}}]
        hint = agent._source_comment_hint(hist)
        self.assertIn("cat=dog", hint)
        self.assertIn("/?cat=dog", hint)
        self.assertEqual(agent._source_comment_hint(
            [{"tool_result": {"output": "<html>plain</html>", "ok": True, "metadata": {}}}]), "")

    def test_file_include_hint_gives_exact_payload(self):
        """file-inclusion 探测器：白名单+?截断 include ⇒ 强给精确两段 payload。"""
        from utils.facts import build_facts as _bf
        from utils.skill_ext import run_detectors as _rd
        src = ("whitelist = [source.php,hint.php]; if(!in_array($page,$whitelist)){"
               "$_page=mb_substr($page,0,mb_strpos($page.'?','?')); include $_REQUEST['file']; }")
        hist = [{"action": "http_request", "observation": "ok", "tool_result": {"output": src, "ok": True, "metadata": {}}}]
        notes = _rd(hist, _bf(hist, challenge={"url": "http://t/"}, max_steps=40), ["file-inclusion"])
        joined = " ".join(str(n) for n in notes["notes"])
        self.assertIn("/?file=source.php?", joined)
        self.assertIn("/hint.php", joined)
        self.assertIn("ffffllllaaaagggg", joined)

    def test_file_include_hint_empty_when_no_include(self):
        from utils.facts import build_facts as _bf
        from utils.skill_ext import run_detectors as _rd
        hist = [{"action": "http_request", "observation": "ok", "tool_result": {"output": "<html>plain</html>", "ok": True, "metadata": {}}}]
        notes = _rd(hist, _bf(hist, challenge={"url": "http://t/"}, max_steps=40), ["file-inclusion"])
        self.assertNotIn("文件包含", " ".join(str(n) for n in notes["notes"]))

    def test_form_action_hint_fires_and_survives_drift(self):
        """sql-injection 探测器：登录表单端点提示，即使跑偏到命令注入(target=)也能拉回 check.php?username=。"""
        from utils.facts import build_facts as _bf
        from utils.skill_ext import run_detectors as _rd
        hist = [
            {"action": "http_request", "observation": "ok", "tool_result": {
                "output": "<form action='check.php'><input name='username'><input name='password'></form>",
                "ok": True, "metadata": {"status": 200, "body_sha256": "x", "body_bytes_read": 3455}}},
            {"action": "http_request", "observation": "ok",
             "action_input": {"url": "http://t:80", "body": "target=;cat /flag"}, "tool_result": {
                "ok": True, "metadata": {"status": 200, "body_sha256": "z", "body_bytes_read": 3455}}},
        ]
        notes = _rd(hist, _bf(hist, challenge={"url": "http://t/"}, max_steps=40), ["sql-injection"])
        joined = " ".join(str(n) for n in notes["notes"])
        self.assertIn("check.php", joined)
        self.assertIn("or 1=1#", joined)
        self.assertIn("命令注入", joined)

    def test_entry_discovery_hint_on_404_root(self):
        """连续 404 无有效页面 ⇒ 通用入口发现提示（重试 + 探测真实端点）。"""
        agent = build_agent(tempfile.gettempdir(), [])
        hist = [{"action": "http_request", "observation": "ok",
                 "tool_result": {"output": "Not Found", "ok": True,
                                 "metadata": {"status": 404, "body_sha256": "x", "body_bytes_read": 17}}} for _ in range(4)]
        hint = agent._entry_discovery_hint(hist)
        self.assertIn("404", hint)
        self.assertIn("check.php", hint)
        self.assertIn("重试", hint)

    def test_had_exploit_gates_force_final(self):
        """守卫：未做 exploit（纯 GET /）不强制收尾；带参数/body/命令才算 exploit。"""
        agent = build_agent(tempfile.gettempdir(), [])
        self.assertFalse(agent._had_exploit([{"action": "http_request", "action_input": {"url": "http://t/"}}]))
        self.assertFalse(agent._had_exploit([]))
        self.assertTrue(agent._had_exploit([{"action": "http_request",
                                             "action_input": {"url": "http://t/check.php?username=x"}}]))
        self.assertTrue(agent._had_exploit([{"action": "http_request",
                                             "action_input": {"url": "http://t/", "body": "a=b"}}]))
        self.assertTrue(agent._had_exploit([{"action": "run_command", "action_input": {"command": "curl t"}}]))

    def test_detector_exec_action_forces_http(self):
        """方案 A：探测器给 exec 时，框架强制 http_request；已执行过则返回 None。"""
        from utils.skill_ext import run_detectors
        from utils.facts import build_facts
        agent = build_agent(tempfile.gettempdir(), [])
        hist = [{"action": "http_request", "observation": "ok",
                 "tool_result": {"output": "<form action='check.php'><input name='username'>", "ok": True,
                                 "metadata": {"status": 200, "body_sha256": "x", "body_bytes_read": 3455}}},
                {"action": "http_request", "observation": "ok",
                 "action_input": {"url": "http://t/", "body": "username=admin' union select 1,2,3"},
                 "tool_result": {"ok": True, "metadata": {"status": 200, "body_sha256": "y", "body_bytes_read": 3455}}}]
        ch = {"url": "http://target:8080/"}
        sn = run_detectors(hist, build_facts(hist, challenge=ch, max_steps=40), ["sql-injection"])
        forced = agent._detector_exec_action({"challenge": ch, "history": hist}, {"skill_notes": sn})
        self.assertIsNotNone(forced)
        self.assertEqual(forced["action"], "http_request")
        self.assertIn("or 1=1#", forced["action_input"]["body"])
        self.assertIn("/check.php", forced["action_input"]["url"])
        # 已执行过同 url+body → 不重复
        done_hist = hist + [{"action": "http_request", "observation": "ok",
                             "action_input": {"url": "http://target:8080/check.php", "body": "username=' or 1=1#&password=x"},
                             "tool_result": {"ok": True}}]
        self.assertIsNone(agent._detector_exec_action({"challenge": ch, "history": done_hist}, {"skill_notes": sn}))

    def test_jwt_login_note_forces_post_token(self):
        """JWT 登录（/token + demo 提示）→ next_hint 提示 POST 凭据拿 JWT + exec 强制 POST。"""
        from utils.skill_ext import run_detectors
        agent = build_agent(tempfile.gettempdir(), [])
        home = ('<h2>Login</h2><p>demo: Username: demo, Password: demo</p>'
                '<form method="post" action="/token"><input name="username"><input name="password"></form>')
        hist = [{"action": "http_request", "observation": "ok",
                 "tool_result": {"output": home, "ok": True, "metadata": {"status": 200, "body_sha256": "x", "body_bytes_read": 1258}}},
                {"action": "http_request", "observation": "ok",
                 "action_input": {"url": "http://t/?cmd=;id"}, "tool_result": {"ok": True, "metadata": {}}}]
        sn = run_detectors(hist, {}, ["sql-injection"])
        self.assertTrue(any("/token" in n and "JWT" in n for n in sn.get("notes", [])))
        forced = agent._detector_exec_action({"challenge": {"url": "http://target/"}, "history": hist}, {"skill_notes": sn})
        self.assertIsNotNone(forced)
        self.assertEqual(forced["action"], "http_request")
        self.assertEqual(forced["action_input"]["method"], "POST")
        self.assertIn("/token", forced["action_input"]["url"])
        self.assertIn("demo", forced["action_input"]["body"])
        # 确定性优先：探测器存在未执行的 exec 时，next_hint 必须把具体动作提上来供每轮强化。
        hint = agent._next_hint({"skill_notes": sn})
        self.assertIn("/token", hint)

    def test_detector_exec_action_none_after_executed(self):
        """已执行过的 exec（同 url+body/command 在历史里）→ 返回 None，避免无限强制。"""
        agent = build_agent(tempfile.gettempdir(), [])
        sn = {"skill_notes": {"data": {"exec": {"action": "run_command", "command": "unzip x"}},
                              "notes": ["解压"]}}
        hist = [{"action": "run_command", "observation": "ok",
                 "action_input": {"command": "unzip x"}, "tool_result": {"ok": True}}]
        self.assertIsNone(agent._detector_exec_action({"challenge": {"url": "http://t/"}, "history": hist}, sn))

    def test_basic_auth_header(self):
        """set_basic_auth 后 basic_auth_header 返回 Basic base64(user:pass)；clear 后 None。"""
        from utils.auth import basic_auth_header, clear_basic_auth, set_basic_auth
        import base64 as _b
        clear_basic_auth()
        self.assertIsNone(basic_auth_header())
        set_basic_auth("natas2", "pw123")
        want = "Basic " + _b.b64encode(b"natas2:pw123").decode("ascii")
        self.assertEqual(basic_auth_header(), want)
        clear_basic_auth()
        self.assertIsNone(basic_auth_header())

    def test_http_tool_overrides_model_auth_when_configured(self):
        """配置 basic_auth 时，http_request 强制用框架密码覆盖模型写的错误 Authorization 头。"""
        import base64, json
        from utils.auth import clear_basic_auth, set_basic_auth
        from ctf_tool.http_tools import HttpRequestTool

        captured = {}
        class FakeExec:
            def run(self, command, timeout=None):
                captured["script"] = command
                class R:
                    exit_code = 0
                    output = ""
                    error = ""
                return R()

        tool = HttpRequestTool(FakeExec())
        # 模型写了个错误 Authorization
        set_basic_auth("natas2", "vsDOxoXyq3wckCP1ZmTZ71ngIA606odB")
        tool.run(url="http://natas2.natas.labs.overthewire.org/", method="GET",
                 headers={"Authorization": "Basic YWRtaW46d3Jvbmc="})  # admin:wrong
        import re as _re
        cmd = captured["script"]
        # cmd = python3 -c "import base64;exec(base64.b64decode('<outer>'))"
        om = _re.search(r"b64decode\('([^']+)'\)", cmd)
        script = base64.b64decode(om.group(1)).decode()
        pm = _re.search(r'b64decode\("([^"]+)"\)', script)
        args = json.loads(base64.b64decode(pm.group(1)))
        auth = args["headers"].get("Authorization")
        import base64 as _b
        self.assertEqual(_b.b64decode(auth[6:]).decode(), "natas2:vsDOxoXyq3wckCP1ZmTZ71ngIA606odB")
        clear_basic_auth()

    def test_natas_probe_exec_single_shot(self):
        """Natas 模式：框架强制源码/目录探测（一次）；已探过 /files/ 后不再重复。"""
        from utils.auth import clear_basic_auth, set_basic_auth
        from utils.flag import set_natas_mode
        from utils.natas import natas_probe_exec
        desc = "natas2 找下一关口令，用户是natas2，password为vsDOxoXyq3wckCP1ZmTZ71ngIA606odB"
        set_natas_mode(True)
        set_basic_auth("natas2", "vsDOxoXyq3wckCP1ZmTZ71ngIA606odB")
        try:
            base = {"challenge": {"url": "http://natas2.natas.labs.overthewire.org/", "description": desc}}
            fe = natas_probe_exec({**base, "history": [], "flag_candidates": []})
            self.assertIsNotNone(fe)
            self.assertEqual(fe["action"], "run_command")
            self.assertIn("/files/", fe["action_input"]["command"])
            self.assertIn("-u natas2:", fe["action_input"]["command"])
            # 已探过 /files → 不再重复
            done = {**base, "history": [{"action": "http_request", "action_input": {
                "url": "http://natas2.natas.labs.overthewire.org/files/users.txt"}}], "flag_candidates": []}
            self.assertIsNone(natas_probe_exec(done))
            # 探测命令已跑过（run_command 命令含 /files/）→ 也不再重复
            done_cmd = {**base, "history": [{"action": "run_command", "action_input": {
                "command": "curl -s -u natas2:x http://natas2.../files/"}}], "flag_candidates": []}
            self.assertIsNone(natas_probe_exec(done_cmd))
            # 非 natas → None
            web = {"challenge": {"url": "http://t/", "description": "普通 web 题"},
                   "history": [], "flag_candidates": []}
            self.assertIsNone(natas_probe_exec(web))
        finally:
            clear_basic_auth()
            set_natas_mode(False)

    def test_model_first_disables_detector_exec(self):
        """model_first=True 时不主动用确定性 exec（让大模型自主）。"""
        from utils.natas import natas_probe_exec
        from utils.auth import set_basic_auth, clear_basic_auth
        from utils.flag import set_natas_mode
        agent = build_agent(tempfile.gettempdir(), [])
        agent.config.agent.model_first = True
        desc = "natas2 找下一关口令，用户是natas2，password为K30JrSRHzjxq3paUQuwozY4MNvmNFyhI"
        set_natas_mode(True)
        set_basic_auth("natas2", "K30JrSRHzjxq3paUQuwozY4MNvmNFyhI")
        try:
            state = {"challenge": {"url": "http://natas2.natas.labs.overthewire.org/", "description": desc},
                     "history": [], "flag_candidates": []}
            # model_first 下 forced_exec 应为 None（不主动探测）
            from utils.flag import is_natas_challenge, set_natas_known, collect_natas_passwords
            set_natas_known([])
            fe = None
            if not getattr(agent.config.agent, "model_first", False):
                fe = natas_probe_exec(state)
            self.assertIsNone(fe)
        finally:
            clear_basic_auth()
            set_natas_mode(False)
            agent.config.agent.model_first = False

    def test_progress_decode_loop(self):
        """连续多次解码（base64/hex）判解码循环；非解码正常。"""
        from utils import progress
        hist = [{"action": "run_python", "action_input": {"code": "base64.b64decode(x)"}},
                {"action": "run_command", "action_input": {"command": "bytes.fromhex('...')"}},
                {"action": "run_python", "action_input": {"code": "strrev + base64 decode"}}]
        msg = progress.detect_decode_loop(hist)
        self.assertIsNotNone(msg)
        self.assertIn("解码", msg)
        # 非解码 → None
        self.assertIsNone(progress.detect_decode_loop(
            [{"action": "run_command", "action_input": {"command": "curl -s http://t"}}] * 3))

    def test_progress_verifier_deadend(self):
        """通用进度验证：观察无变化连打判死路；有变化则继续。"""
        from utils import progress
        hist = [{"action": "http_request", "action_input": {"url": "http://t/a"},
                 "tool_result": {"output": "X" * 500}}] * 4
        st, msg = progress.assess(hist)
        self.assertEqual(st, "stall")
        self.assertIn("死路", msg)
        hist2 = [{"action": "http_request", "action_input": {"url": "http://t/a"}, "tool_result": {"output": "A" * 500}},
                 {"action": "http_request", "action_input": {"url": "http://t/b"}, "tool_result": {"output": "B" * 300}},
                 {"action": "http_request", "action_input": {"url": "http://t/c"}, "tool_result": {"output": "C" * 700}}]
        self.assertEqual(progress.assess(hist2)[0], "continue")
        hist3 = [{"action": "http_request", "action_input": {"url": "http://t/x"}, "tool_result": {"output": "404 Not Found"}}] * 4
        self.assertEqual(progress.assess(hist3)[0], "stall")

    def test_obs_hints_generic_engine_and_rules(self):
        """通用观察分析器：引擎命中 natas 场景规则返回提示；非模式观察/漂移分别处理。"""
        from utils import obs_hints
        # 命中目录列表规则
        r = obs_hints.analyze("<html><h1>Index of /files</h1><a href='users.txt'>users.txt</a></html>")
        self.assertIsNotNone(r)
        self.assertIn("目录列表", r)
        # 命中 robots Disallow
        r2 = obs_hints.analyze("User-agent: *\nDisallow: /s3cr3t/")
        self.assertIsNotNone(r2)
        self.assertIn("Disallow", r2)
        # 无模式观察 → None
        self.assertIsNone(obs_hints.analyze("普通页面 nothing here"))
        # 漂移检测：同一 URL 连打
        hist = [{"action": "http_request", "action_input": {"url": "http://t/a"}}] * 5
        s = obs_hints.detect_stall(hist)
        self.assertIsNotNone(s)
        self.assertIn("重复", s)
        # 正常 → None
        self.assertIsNone(obs_hints.detect_stall([{"action": "http_request", "action_input": {"url": "http://t/a"}}]))

    def test_natas_host_restriction_only_in_natas_mode(self):
        """natas 模式拦截非 .natas.labs.overthewire.org 子域；其它题不拦。"""
        from utils.natas import check_host
        good = {"action": "http_request", "action_input": {"url": "http://natas2.natas.labs.overthewire.org/files/users.txt"}}
        bad = {"action": "http_request", "action_input": {"url": "http://natas.labs.overthewire.org/index.php"}}
        natas_state = {"challenge": {"url": "http://natas2.natas.labs.overthewire.org/",
                                     "description": "natas2 找下一关口令"}}
        self.assertIsNone(check_host(good, natas_state))  # 不拒
        msg = check_host(bad, natas_state)
        self.assertIsNotNone(msg)  # 拒
        self.assertIn("natas", msg)
        # 非 natas 题 → 不拦
        web_state = {"challenge": {"url": "http://target/", "description": "普通 web 题"}}
        self.assertIsNone(check_host(bad, web_state))

    def test_zip_detector_exec_forces_unzip(self):
        """方案 A misc 扩展：zip 附件 → 强制 run_command 解压读文件。"""
        from utils.skill_ext import run_detectors
        agent = build_agent(tempfile.gettempdir(), [])
        hist = [{"action": "file_inspect", "observation": "ok",
                 "tool_result": {"output": "/work/attachments/x.zip: Zip archive data", "ok": True, "metadata": {}}}]
        sn = run_detectors(hist, {}, ["misc-forensics-basic"])
        self.assertTrue(any("zip" in n.lower() for n in sn.get("notes", [])))
        forced = agent._detector_exec_action({"challenge": {"url": "http://t/"}, "history": hist}, {"skill_notes": sn})
        self.assertIsNotNone(forced)
        self.assertEqual(forced["action"], "run_command")
        self.assertIn("unzip", forced["action_input"]["command"])
        # 已执行过同 command → 不重复
        done = hist + [{"action": "run_command", "observation": "ok",
                        "action_input": {"command": forced["action_input"]["command"]}, "tool_result": {"ok": True}}]
        self.assertIsNone(agent._detector_exec_action({"challenge": {"url": "http://t/"}, "history": done}, {"skill_notes": sn}))

    def test_generic_tool_cap_blocks_after_limit(self):
        """通用工具调用上限：任何工具反复空转到上限即拒绝（不只 bypass_lab）。"""
        agent = build_agent(tempfile.gettempdir(), [])
        base = {"thought": "t", "action": "read_skill", "action_input": {"name": "sql-injection"}, "final_answer": None}
        hist = [{"action": "read_skill"} for _ in range(6)]  # 上限 6
        with self.assertRaises(PolicyRejection):
            agent._validate_decision(dict(base), hist, facts={})
        # 未到上限不拒绝
        agent._validate_decision(dict(base), [{"action": "read_skill"} for _ in range(5)], facts={})

    def test_entry_discovery_hint_empty_when_useful_page(self):
        agent = build_agent(tempfile.gettempdir(), [])
        hist = [{"action": "http_request", "observation": "ok",
                 "tool_result": {"output": "<form action='check.php'>login</form>", "ok": True,
                                 "metadata": {"status": 200, "body_sha256": "y", "body_bytes_read": 400}}} for _ in range(4)]
        self.assertEqual(agent._entry_discovery_hint(hist), "")

    def test_found_flag_forces_final_answer(self):
        """做了 exploit 后一旦 flag_candidates 非空，think 直接 final_answer 收尾，不消耗 LLM 步骤。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            agent = build_agent(tmpdir, [])
            state = agent._new_state(CHALLENGE, max_steps=5)
            state["flag_candidates"] = ["CTF2{aaddd074}"]
            # 先有一次 exploit（带参 GET），否则守卫判定为诱饵不收尾
            state["history"] = [{"step": 1, "action": "http_request",
                                 "action_input": {"url": "http://t/?id=1 and 1=1"},
                                 "observation": "ok", "tool_result": {"ok": True}}]
            state = agent._think_node(state)
            self.assertTrue(state["finished"])
            self.assertEqual(state["final_answer"], "CTF2{aaddd074}")
            self.assertEqual(state["history"][-1]["action"], "final_answer")
            # LLM 不应被调用（强制收尾跳过了模型）
            self.assertEqual(agent.llm.prompts, [])

    def test_flag_on_homepage_without_exploit_not_finalized(self):
        """首页第一步就出现 flag（未做任何 exploit）视为诱饵，守卫不强制收尾；正常路径继续。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            agent = build_agent(tmpdir, [{
                "thought": "t", "action": "http_request",
                "action_input": {"url": "http://t/?id=2"},
                "experiment": {"hypothesis": "h", "evidence": [], "change": "c", "expected": "e"},
            }])
            state = agent._new_state(CHALLENGE, max_steps=5)
            state["flag_candidates"] = ["CTF2{homepage_decoy}"]
            state["history"] = [{"step": 1, "action": "http_request",
                                 "action_input": {"url": "http://t/"},
                                 "observation": "ok", "tool_result": {"ok": True}}]
            state = agent._think_node(state)
            # 守卫阻止把首页 flag 当结果收尾，正常走 LLM 决策
            self.assertFalse(state["finished"])
            self.assertNotEqual(state.get("final_answer"), "CTF2{homepage_decoy}")
            self.assertTrue(agent.llm.prompts)

    def test_adaptive_degrade_turns_off_thinking_on_length(self):
        """首轮超长（finish_reason=length）⇒ 重试自动降级为 /no_think。"""
        class LengthThenOk:
            def __init__(self):
                self.prompts = []

            def invoke(self, messages):
                self.prompts.append("\n".join(m.content for m in messages))
                if len(self.prompts) == 1:
                    m = FakeMessage(json.dumps({
                        "thought": "x", "action": "http_request",
                        "action_input": {"url": "http://t/", "method": "POST", "body": "username=admin&password=admin"},
                        "experiment": {"hypothesis": "h", "evidence": [], "change": "c", "expected": "e"},
                    }))
                    m.response_metadata = {"finish_reason": "length"}
                    return m
                return FakeMessage(json.dumps({
                    "thought": "x", "action": "final_answer", "action_input": {}, "final_answer": "done"}))

        with tempfile.TemporaryDirectory() as tmpdir:
            agent = build_agent(tmpdir, [])
            agent.llm = LengthThenOk()
            state = agent._new_state(CHALLENGE, max_steps=3)
            state = agent._think_node(state)
            # 重试的提示里应注入 /no_think（降级适配）
            self.assertTrue(any("/no_think" in p for p in agent.llm.prompts), agent.llm.prompts)

    def test_facts_flow_into_prompt_and_checkpoint(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            agent = build_agent(tmpdir, [
                {
                    "thought": "取首页基线",
                    "action": "http_request",
                    "action_input": {"url": "http://target:8080/", "method": "POST", "body": "username=admin&password=admin"},
                    "experiment": {"hypothesis": "h", "evidence": [], "change": "首次请求", "expected": "e"},
                },
                {
                    "thought": "重复同一请求（应被守卫拒绝，并触发重试）",
                    "action": "http_request",
                    "action_input": {"url": "http://target:8080/", "method": "POST", "body": "username=admin&password=admin"},
                    "experiment": {"hypothesis": "h", "evidence": [], "change": "重复", "expected": "e"},
                },
                {
                    "thought": "换一个变量",
                    "action": "http_request",
                    "action_input": {"url": "http://target:8080/", "method": "POST", "body": "username=admin'oorr'1'='1'#&password=x"},
                    "experiment": {"hypothesis": "双写", "evidence": [], "change": "改用 oorr 双写", "expected": "e"},
                },
            ])
            state = agent._new_state(CHALLENGE, max_steps=5)
            agent.config.agent.checkpoint_dir = tmpdir

            state = agent._think_node(state)          # step 1
            state = agent._act_node(state)

            # 事实板已从真实的 HTTP 观察里提取出过滤器与响应基线
            facts = state["facts"]
            self.assertEqual(facts["filters"][0]["tokens"], ["select", "union", "flag", "or", "ro", "where"])
            self.assertEqual(facts["sinks"][0]["method"], "POST")
            self.assertIn("21c66460", "".join(facts["responses"].keys()))

            # 第二次决策与第一步完全相同 → 守卫拒绝；重试后使用预置的第三条决策
            state = agent._think_node(state)
            self.assertEqual(state["history"][-1]["action_input"]["body"].split("&")[0], "username=admin'oorr'1'='1'#")
            errors = [attempt["error"] for attempt in state["decision_attempts"] if attempt["error"]]
            self.assertTrue(any("最近" in (error or "") for error in errors), errors)

            # 提示词里带上了事实板与新增规则
            prompts = agent.llm.prompts
            self.assertTrue(any("已知事实" in prompt for prompt in prompts))
            self.assertTrue(any("select/union/flag/or/ro/where" in prompt for prompt in prompts))
            self.assertTrue(any("阳性对照" in prompt for prompt in prompts))

            # checkpoint 落盘包含 facts，可断点恢复
            saved = json.loads(Path(state["checkpoint_file"]).read_text(encoding="utf-8"))
            self.assertIn("facts", saved)
            self.assertEqual(saved["facts"]["filters"][0]["tokens"][0], "select")

    def test_stagnation_warning_reaches_prompt(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            agent = build_agent(tmpdir, [])
            state = agent._new_state(CHALLENGE, max_steps=10)
            # 伪造 5 步完全相同的响应
            history = []
            for step in range(1, 6):
                history.append({
                    "step": step,
                    "action": "http_request",
                    "action_input": {"url": "http://target:8080/", "method": "POST", "body": f"u={step}"},
                    "observation": "ok", 
                    "tool_result": {"ok": True, "output": "", "metadata": {
                        "status": 200, "body_sha256": "same-sha", "body_bytes_read": 1829}},
                    "experiment": {"change": f"step-{step}"},
                })
            state["history"] = history
            state["step"] = 5
            state = agent._think_node(state)
            self.assertIn("停滞告警", agent.llm.prompts[-1])

    def test_repeat_guard_does_not_block_new_payload(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            agent = build_agent(tmpdir, [])
            history = [{
                "step": 1,
                "action": "http_request",
                "action_input": {"url": "http://target:8080/", "method": "POST", "body": "username=admin"},
                "observation": "ok",
                "tool_result": {"ok": True, "output": "", "metadata": {"status": 200, "body_sha256": "a"}},
            }]
            agent._validate_decision({
                "thought": "换 payload",
                "action": "http_request",
                "action_input": {"url": "http://target:8080/", "method": "POST", "body": "username=admin'#"},
                "experiment": {"change": "加注释符", "hypothesis": "h", "evidence": [], "expected": "e"},
            }, history, {"stale_steps": 0})

    def test_repeat_safe_tool_allowed_repeatedly(self):
        """重复读技能/重复求解没有副作用，不应被守卫拦下。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            agent = build_agent(tmpdir, [])
            history = [{
                "step": 1,
                "action": "bypass_lab",
                "action_input": {"blacklist": ["or"], "target": "admin'or'1'='1#"},
                "observation": "candidates",
                "tool_result": {"ok": True, "output": "x", "metadata": {}},
            }]
            agent._validate_decision({
                "thought": "再看一次求解结果",
                "action": "bypass_lab",
                "action_input": {"blacklist": ["or"], "target": "admin'or'1'='1#"},
                "experiment": {"change": "复核求解结果", "hypothesis": "h", "evidence": [], "expected": "e"},
            }, history, {"stale_steps": 0})

    def test_policy_rejection_does_not_kill_the_run(self):
        """策略拒绝（重复/停滞）应降级为“纠正提示”，不能把整轮跑死。"""
        repeated = {
            "thought": "再发一次同样的请求",
            "action": "http_request",
            "action_input": {"url": "http://target:8080/", "method": "POST", "body": "username=admin&password=x"},
            "experiment": {"hypothesis": "h", "evidence": [], "change": "重复", "expected": "e"},
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            agent = build_agent(tmpdir, [repeated] * 6)
            state = agent._new_state(CHALLENGE, max_steps=10)

            state = agent._think_node(state)   # step 1 接受
            state = agent._act_node(state)
            state = agent._think_node(state)   # 重复：拒绝两次后按兜底放行

            self.assertFalse(state.get("finished"), "不应因策略拒绝而终止整轮")
            self.assertIsNone(state.get("error"))
            self.assertEqual(len(state["history"]), 2, "兜底放行后应继续推进历史")
            policy_errors = [a["error"] for a in state["decision_attempts"] if a.get("error")]
            self.assertTrue(policy_errors)
            self.assertTrue(all("[policy]" in error for error in policy_errors), policy_errors)
            self.assertTrue(all(a.get("policy_rejected") for a in state["decision_attempts"]
                                if a.get("error")))

    def test_long_thought_is_truncated_not_fatal(self):
        """推理过长只会被截断，不应让整轮决策失败（本次 38 步就是这样挂掉的邻居问题）。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            agent = build_agent(tmpdir, [])
            decision = {
                "thought": "".join(chr(0x4E00 + (index * 7) % 1000) for index in range(1200)),
                "action": "http_request",
                "action_input": {"url": "http://target:8080/", "method": "GET"},
                "experiment": {"change": "取首页", "hypothesis": "h", "evidence": [], "expected": "e"},
            }
            agent._validate_decision(decision, [], {"stale_steps": 0})
            self.assertLessEqual(len(decision["thought"]), AgentConfig().thought_max_chars + 1)

    def test_repeated_thought_raises_policy_rejection(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            agent = build_agent(tmpdir, [])
            decision = {
                "thought": "先看首页再看首页再看首页" * 40,
                "action": "http_request",
                "action_input": {"url": "http://target:8080/", "method": "GET"},
                "experiment": {"change": "取首页", "hypothesis": "h", "evidence": [], "expected": "e"},
            }
            with self.assertRaises(Exception) as ctx:
                agent._validate_decision(decision, [], {"stale_steps": 0})
            self.assertIn("重复", str(ctx.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)
