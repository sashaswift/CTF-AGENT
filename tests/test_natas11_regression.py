"""natas11 失败回归：观察可见性、路由、事实板去偏、XOR cookie 知识。

对应 ``checkpoints/run_20261202_093924.json``（natas11，20 步全烧在 SQL 假设上）。
这些用例不依赖 checkpoints/ 目录，用同形状的合成数据固定行为。
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent.prompts import build_react_prompt, format_history  # noqa: E402
from ctf_tool.base import ToolResult  # noqa: E402
from utils.facts import build_facts, render_facts  # noqa: E402
from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.obs_hints import analyze  # noqa: E402
from utils.progress import detect_decode_loop  # noqa: E402
from utils.router import classify  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"

NATAS_CHALLENGE = {
    "description": "这是一个授权 CTF Web 题，已知用户是natas11，password为VUMQDmuITOEHzhviLE5V0VG9cPMQkxyd，请尝试找到下一关的口令",
    "url": "http://natas11.natas.labs.overthewire.org/",
    "file": None,
    "notes": "",
}

HOMEPAGE = (
    '<html><head><script>var wechallinfo = { "level": "natas11", "pass": "VUM..." };</script></head>'
    "<body>Cookies are protected with XOR encryption<br/><br/>"
    '<form>Background color: <input name=bgcolor value="#ffffff"></form></body></html>'
)

# 形状与真实 index-source.html 一致：HTML 高亮 + 实体编码，正文远超观察上限。
XOR_SOURCE = (
    '<code><span style="color: #000000">&lt;?php<br />'
    '$defaultdata = array( "showpassword" =&gt; "no", "bgcolor" =&gt; "#ffffff");<br />'
    'function xor_encrypt($in) { $key = \'&lt;censored&gt;\'; ... return $outText; }<br />'
    '$tempdata = json_decode(xor_encrypt(base64_decode($_COOKIE["data"])), true);<br />'
    'if($data["showpassword"] == "yes") { print "The password for natas12 is ..."; }<br />'
    'function saveData($d) { setcookie("data", base64_encode(xor_encrypt(json_encode($d)))); }<br />'
    "</span></code>" + ("<!-- padding -->" * 900)
)


class TestObservationExcerpt(unittest.TestCase):
    def test_long_output_puts_key_lines_first(self):
        result = ToolResult(ok=True, output=XOR_SOURCE, metadata={"status": 200})
        observation = result.to_observation()
        head = observation[:700]
        self.assertIn("[关键行]", head)
        self.assertIn("xor_encrypt", head)
        self.assertIn("base64_decode", head)
        self.assertIn("showpassword", head)
        self.assertIn("setcookie", head)
        # 关键行必须完整落在历史回放窗口内，而不是排在 12000 字符的末尾
        self.assertGreater(len(observation), 700)

    def test_short_output_is_unchanged(self):
        result = ToolResult(ok=True, output="hello")
        self.assertEqual(result.to_observation(), "ok: True\n\noutput:\nhello")
        self.assertNotIn("关键行", result.to_observation())

    def test_history_window_shows_cookie_value(self):
        observation = (
            "ok: True\n\nmetadata:\n{'status': 200, 'headers': {'Set-Cookie': "
            "'data=EGAgHwQ1IxYYMSQYGSZxTUksPFVHYDEQCC0%2FGBlgaVVIJDURDSQ1VRY%3D'}}\n\noutput:\n"
            + ("x" * 2000)
        )
        text = format_history([{"step": 1, "thought": "t", "action": "http_request",
                                "action_input": {}, "observation": observation}])
        self.assertIn("Set-Cookie", text)
        self.assertIn("EGAgHwQ1IxYYMSQYGSZxTUk", text)

    def test_prompt_carries_source_key_lines(self):
        result = ToolResult(ok=True, output=XOR_SOURCE, metadata={"status": 200})
        history = [{"step": 1, "thought": "看源码", "action": "http_request",
                    "action_input": {"url": NATAS_CHALLENGE["url"]},
                    "observation": result.to_observation()}]
        prompt = build_react_prompt(
            challenge=NATAS_CHALLENGE, tools=[], history=history, flag_candidates=[],
            step=1, max_steps=20,
        )
        self.assertIn("xor_encrypt", prompt)
        self.assertIn("showpassword", prompt)


class TestNatas11Route(unittest.TestCase):
    def test_xor_cookie_routes_to_web_auth(self):
        history = [{"step": 1, "action": "run_command", "observation": "ok",
                    "tool_result": {"ok": True, "output": HOMEPAGE, "metadata": {}}}]
        route = classify(NATAS_CHALLENGE, history)
        self.assertEqual(route["category"], "web-auth")
        self.assertGreater(route["confidence"], 0.8)

    def test_sql_login_still_routes_to_sql(self):
        route = classify({"description": "登录题，提示 Hack admin password，可能有 WAF"})
        self.assertEqual(route["category"], "web-sql")


class TestFactsDebias(unittest.TestCase):
    def _item(self, output, body):
        return {"step": 1, "action": "http_request",
                "action_input": {"url": "http://t/index.php", "method": "POST", "body": body},
                "observation": "ok",
                "tool_result": {"ok": True, "output": output,
                                "metadata": {"status": 200, "body_sha256": "s", "body_bytes_read": 10}}}

    def test_request_only_params_are_not_injection_points(self):
        # natas11：页面只有 bgcolor 表单，模型自己 POST 了 secret/submit
        facts = build_facts([self._item(HOMEPAGE, "secret=abc&submit=Submit")],
                            challenge={"url": "http://t/"}, max_steps=20)
        self.assertEqual(facts["sinks"][0]["origin"], "request")
        rendered = render_facts(facts)
        self.assertIn("已交互端点", rendered)
        self.assertNotIn("候选注入点", rendered)

    def test_real_form_fields_are_injection_points(self):
        page = ('<form method="post"><input type="text" name="username">'
                '<input type="password" name="password"><input type="submit" name="submit"></form>')
        facts = build_facts([self._item(page, "username=admin&password=x&submit=1")],
                            challenge={"url": "http://t/"}, max_steps=20)
        self.assertEqual(facts["sinks"][0]["origin"], "form")
        rendered = render_facts(facts)
        self.assertIn("候选注入点", rendered)
        self.assertNotIn("已交互端点", rendered)

    def test_stall_hint_has_no_sql_payload_bias(self):
        history = [self._item(HOMEPAGE, f"secret={i}") for i in range(1, 6)]
        rendered = render_facts(build_facts(history, challenge={"url": "http://t/"}, max_steps=30))
        self.assertIn("停滞告警", rendered)
        self.assertNotIn("构造能通过过滤的注入载荷", rendered)

    def test_decode_loop_hint_is_neutral(self):
        history = [{"action": "run_python", "action_input": {"code": "import base64; base64.b64decode(x)"}}
                   for _ in range(3)]
        hint = detect_decode_loop(history) or ""
        self.assertIn("解码", hint)
        self.assertNotIn("应试命令注入", hint)


class TestXorCookieSupport(unittest.TestCase):
    def test_obs_rule_fires_on_homepage(self):
        hint = analyze(HOMEPAGE) or ""
        self.assertIn("Cookie", hint)
        self.assertIn("showpassword", hint)
        # 系统提示只保留前 300 字符，提示必须在这之内讲完关键格式
        self.assertLessEqual(len(hint), 300)
        self.assertIn("无空格", hint)

    def test_knowledge_entry_matches_source_and_leads_playbook(self):
        store = KnowledgeStore(KNOWLEDGE)
        hits = store.match_triggers(HOMEPAGE + XOR_SOURCE)
        self.assertIn("web-natas-xor-cookie", [hit["id"] for hit in hits])
        playbook = store.playbook(NATAS_CHALLENGE["description"] + " " + XOR_SOURCE,
                                  category="web-auth")
        self.assertIn("web-natas-xor-cookie", playbook["sources"])
        self.assertTrue(any("Set-Cookie" in step or "base64" in step for step in playbook["steps"][:5]),
                        playbook["steps"][:5])


class TestNatasCookieExec(unittest.TestCase):
    """确定性兜底：只在 natas + XOR cookie 线索时触发一次，其它题完全不受影响。"""

    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas11", "pw")
        self.addCleanup(clear_basic_auth)

    def _state(self, description, output):
        return {
            "challenge": {"description": description,
                          "url": "http://natas11.natas.labs.overthewire.org/"},
            "history": [{"step": 1, "action": "run_command", "observation": "ok",
                         "tool_result": {"ok": True, "output": output, "metadata": {}}}],
        }

    def test_fires_once_for_natas_xor_cookie(self):
        from utils.natas import cookie_exec
        state = self._state("natas11 找下一关口令", HOMEPAGE)
        decision = cookie_exec(state)
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_COOKIE_EXEC", code)
        self.assertIn('{"showpassword":"no","bgcolor":"#ffffff"}', code)
        self.assertIn("SELFCHECK", code)
        self.assertIn("http://natas11.natas.labs.overthewire.org/", code)

        # 已执行过 → 不重复
        state["history"].append({"step": 2, "action": "run_python", "observation": "ok",
                                 "tool_result": {"ok": True, "output": "", "metadata": {}},
                                 "action_input": decision["action_input"]})
        self.assertIsNone(cookie_exec(state))

    def test_not_fired_without_xor_evidence(self):
        from utils.natas import cookie_exec
        other = "<html><body>just a login form</body></html>"
        self.assertIsNone(cookie_exec(self._state("natas11 找下一关口令", other)))

    def test_not_fired_for_non_natas(self):
        from utils.natas import cookie_exec
        state = self._state("普通 Web 题，找 flag", HOMEPAGE)
        self.assertIsNone(cookie_exec(state))

    def test_not_fired_when_host_is_not_natas(self):
        from utils.natas import cookie_exec
        state = self._state("natas11 找下一关口令", HOMEPAGE)
        state["challenge"]["url"] = "http://evil.example.com/"
        self.assertIsNone(cookie_exec(state))

    def test_not_fired_when_flag_already_found(self):
        from utils.natas import cookie_exec
        state = self._state("natas11 找下一关口令", HOMEPAGE)
        state["flag_candidates"] = ["EAGkE8uzFTxeoTT2mMst9Xy7PX6guEng"]
        self.assertIsNone(cookie_exec(state))


if __name__ == "__main__":
    unittest.main(verbosity=2)
