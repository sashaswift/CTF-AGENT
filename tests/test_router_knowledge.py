"""题型路由 / 知识库触发器 / 技能目录的回归测试。"""

from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent.prompts import build_react_prompt  # noqa: E402
from ctf_tool.skill_tools import ReadSkillTool, skill_catalog, skill_paths  # noqa: E402
from utils.facts import build_facts  # noqa: E402
from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.skill_ext import run_detectors  # noqa: E402
from utils.router import classify, render_route  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"


class TestRouter(unittest.TestCase):
    def test_sql_login_challenge(self):
        route = classify({"description": "这是一个授权 CTF Web 题，请尝试找到 flag。",
                          "url": "http://172.17.0.13:12254/",
                          "notes": "登录表单，提示 Hack admin password"})
        self.assertEqual(route["category"], "web-sql")
        self.assertEqual(route["skill"], "sql-injection")
        self.assertGreater(route["confidence"], 0.5)

    def test_pwn_from_observation(self):
        history = [{"observation": "ok: True\n\noutput:\n./chall: ELF 64-bit LSB executable"}]
        route = classify({"description": "附件题", "file": "/work/attachments/chall"}, history)
        self.assertEqual(route["category"], "pwn")
        self.assertEqual(route["skill"], "pwn-binary-basic")

    def test_misc_by_extension(self):
        route = classify({"description": "杂项", "file": "/work/attachments/traffic.pcap"})
        self.assertEqual(route["category"], "misc")

    def test_crypto_by_description(self):
        route = classify({"description": "RSA 题：n = 123456789012345678901, e = 3, c = 42"})
        self.assertEqual(route["category"], "crypto")

    def test_unknown_is_safe(self):
        route = classify({"description": "看看这个"})
        self.assertEqual(route["category"], "unknown")
        self.assertIsNone(route["skill"])
        self.assertIn("未判定", render_route(route))

    def test_file_inclusion_from_highlighted_source_early_step(self):
        """白名单文件包含：源码在很早的 step 返回且带高亮 span 标签，路由仍要判 file-inclusion。"""
        src = ("<span>&lt;?php highlight_file(__FILE__); class emmm { "
               "public static function checkFile(&amp;$page){ $whitelist = [\"source\"=>\"source.php\"]; "
               "if(in_array($page,$whitelist)){return true;} "
               "$_page=mb_substr($page,0,mb_strpos($page.'?','?')); "
               "} } if(!empty($_REQUEST['file']) &amp;&amp; is_string($_REQUEST['file']) "
               "&amp;&amp; emmm::checkFile($_REQUEST['file'])){ include $_REQUEST['file']; }</span>")
        history = [{"action": "http_request", "observation": "ok",
                    "tool_result": {"output": "<!DOCTYPE html><!--source.php--><br>", "ok": True}},
                   {"action": "http_request", "observation": "ok",
                    "tool_result": {"output": src, "ok": True, "metadata": {}}}]
        route = classify({"description": "授权 CTF Web 题"}, history)
        self.assertEqual(route["category"], "web-file-inclusion")
        self.assertEqual(route["skill"], "file-inclusion")
        # file-inclusion 探测器应给出精确两段 payload
        from utils.facts import build_facts
        from utils.skill_ext import run_detectors
        notes = run_detectors(history, build_facts(history, challenge={}, max_steps=40), ["file-inclusion"])
        joined = " ".join(str(n) for n in notes["notes"])
        self.assertIn("/?file=source.php?", joined)


class TestKnowledgePlaybook(unittest.TestCase):
    def setUp(self):
        self.store = KnowledgeStore(KNOWLEDGE)

    def test_all_curated_entries_are_valid(self):
        for path in (KNOWLEDGE / "curated").glob("*.json"):
            entry = json.loads(path.read_text(encoding="utf-8"))
            self.assertIn("id", entry, path.name)
            for pattern in entry.get("triggers") or []:
                re.compile(pattern)  # 触发器必须是合法正则
            self.assertIsInstance(entry.get("playbook") or [], list)

    def test_trigger_matches_waf_source(self):
        hits = self.store.match_triggers("function waf($var){ $blacklist = array(\"select\",\"union\"); }")
        self.assertTrue(hits)
        self.assertEqual(hits[0]["id"], "sql-login-constant-failure-page")

    def test_playbook_from_description(self):
        playbook = self.store.playbook("登录题，提示 Hack admin password，可能有 WAF",
                                       category="web-sql")
        self.assertTrue(playbook["steps"])
        self.assertIn("sql-injection", playbook["skills"])
        self.assertGreaterEqual(playbook["budget"], 4)

    def test_playbook_empty_for_unknown(self):
        playbook = self.store.playbook("随便聊聊", category="unknown")
        self.assertEqual(playbook["steps"], [])

    def test_command_injection_playbook_merges(self):
        pb = self.store.playbook("cmd 参数命令注入，读 /flag 但空格被过滤", category="web-command-injection")
        joined = " ".join(pb["steps"])
        self.assertIn("command-template-injection", pb["skills"])
        self.assertTrue(any("$IFS" in s or "cat" in s for s in pb["steps"]), joined)

    def test_ping_command_injection_detector_fires(self):
        """PING 表单 ⇒ 探测器给出 target=;id oracle 与 target=;cat /flag。"""
        hist = [{
            "action": "http_request", "observation": "ok",
            "tool_result": {"ok": True,
                            "output": '<h1>PING</h1><form><input name="target" placeholder="输入要ping的地址"></form><pre></pre>',
                            "metadata": {"status": 200, "body_sha256": "x", "body_bytes_read": 607}},
        }]
        facts = build_facts(hist, challenge={"url": "http://t/"}, max_steps=40)
        notes = run_detectors(hist, facts, ["command-template-injection"])
        joined = " ".join(str(n) for n in notes["notes"])
        self.assertIn("PING", joined)
        self.assertIn(";id", joined)
        self.assertIn(";cat /flag", joined)

    def test_whitelist_trim_playbook_merges(self):
        """白名单+?截断文件包含知识条目：有效、指向 file-inclusion、合并路径穿越 payload。"""
        import json
        entry = json.loads((ROOT / "knowledge" / "curated" / "web-file-inclusion-whitelist-trim.json")
                           .read_text(encoding="utf-8"))
        self.assertEqual(entry["category"], "web-file-inclusion")
        self.assertEqual(entry["skill"], "file-inclusion")
        pb = self.store.playbook(
            "源码是 whitelist + include $_REQUEST['file']，mb_substr 在 '?' 截断，flag 在 ffffllllaaaagggg",
            category="web-file-inclusion")
        joined = " ".join(pb["steps"])
        self.assertIn("file-inclusion", pb["skills"])
        self.assertIn("../../", joined)


class TestSkills(unittest.TestCase):
    def test_catalog_covers_multiple_categories(self):
        catalog = skill_catalog()
        for name in ("sql-injection", "source-disclosure", "crypto-rsa-basic",
                     "misc-forensics-basic", "reverse-static-basic", "pwn-binary-basic"):
            self.assertIn(name, catalog, catalog)
        self.assertIn("ctf-crypto", catalog)

    def test_read_skill_cross_category(self):
        tool = ReadSkillTool()
        for name in ("crypto-rsa-basic", "misc-forensics-basic", "pwn-binary-basic"):
            result = tool.run(name=name)
            self.assertTrue(result.ok, name)
            self.assertIn("最短路径", result.output)

    def test_skill_paths_are_under_skills_dir(self):
        for name, path in skill_paths().items():
            self.assertEqual(path.name, "SKILL.md", name)
            self.assertEqual(path.parent.parent.parent.name, "skills", name)

    def test_command_injection_entry_valid_and_merges(self):
        """命令注入知识条目：有效、指向通用技能、触发后合并具体 payload 起手式。"""
        import json
        entry = json.loads((ROOT / "knowledge" / "curated" / "web-command-injection-basic-playbook.json")
                           .read_text(encoding="utf-8"))
        self.assertEqual(entry["category"], "web-command-injection")
        self.assertEqual(entry["skill"], "command-template-injection")
        self.assertEqual(entry["status"], "curated")


class TestPromptInjection(unittest.TestCase):
    def test_prompt_contains_route_and_playbook(self):
        route = classify({"description": "登录题 Hack admin password"})
        playbook = KnowledgeStore(KNOWLEDGE).playbook("登录题 Hack admin password",
                                                      category=route["category"])
        prompt = build_react_prompt(
            challenge={"description": "登录题"},
            tools=[],
            history=[],
            flag_candidates=[],
            step=0,
            max_steps=30,
            route=route,
            playbook=playbook,
        )
        self.assertIn("题型路由", prompt)
        self.assertIn("起手式", prompt)
        self.assertIn("sql-injection", prompt)
        self.assertIn("预计", prompt)

    def test_agent_injects_route_and_playbook(self):
        """接线验证：_think_node 要把路由与起手式真的放进提示词。"""
        import json as _json
        from types import SimpleNamespace

        from agent.react_agent import CtfReactAgent
        from utils.config import AgentConfig

        class FakeMessage:
            content = _json.dumps({"thought": "取首页", "action": "run_command",
                                   "action_input": {"command": "true"},
                                   "experiment": {"change": "x", "hypothesis": "h",
                                                  "evidence": [], "expected": "e"}},
                                  ensure_ascii=False)
            response_metadata = {"finish_reason": "stop"}
            usage_metadata = None

        class FakeLlm:
            def __init__(self):
                self.prompts = []

            def invoke(self, messages):
                self.prompts.append(messages[-1].content)
                return FakeMessage()

        class DummyTool:
            name = "run_command"
            description = "dummy"

            class args_schema:  # noqa: N801 - 占位 schema
                def __init__(self, **kwargs):
                    pass

            def run(self, **kwargs):
                raise AssertionError("不应执行")

        agent = object.__new__(CtfReactAgent)
        agent.config = SimpleNamespace(agent=AgentConfig(
            knowledge_enabled=True, knowledge_dir=str(KNOWLEDGE), checkpoint_dir=str(ROOT / "checkpoints")))
        agent.tools = {"run_command": DummyTool()}
        agent.llm = FakeLlm()

        state = agent._new_state({"description": "登录题 Hack admin password",
                                  "url": "http://x/", "file": None, "notes": ""}, max_steps=10)
        state = agent._think_node(state)

        prompt = agent.llm.prompts[-1]
        self.assertIn("题型路由", prompt)
        self.assertIn("web-sql", prompt)
        self.assertIn("起手式", prompt)
        self.assertEqual(state["route"]["category"], "web-sql")
        self.assertTrue(state["playbook"]["steps"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
