"""natas12 失败回归：凭据预检/401 早停、上传路由、上传 playbook、JSON 容错。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

from pydantic import BaseModel, ConfigDict

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent.react_agent import CtfReactAgent  # noqa: E402
from utils.config import AgentConfig  # noqa: E402
from utils.knowledge import KnowledgeStore  # noqa: E402
from utils.natas import auth_failure, auth_hint, upload_exec  # noqa: E402
from utils.router import classify  # noqa: E402

KNOWLEDGE = ROOT / "knowledge"
CHALLENGE = {
    "description": "这是一个授权 CTF Web 题，已知用户是natas12，password为AGkE8uzFTxeoTT2mMst9Xy7PX6guEng，请尝试找到下一关的口令",
    "url": "http://natas12.natas.labs.overthewire.org/",
    "file": None,
    "notes": "",
}
UPLOAD_PAGE = (
    '<form enctype="multipart/form-data" action="index.php" method="POST">'
    '<input type="hidden" name="MAX_FILE_SIZE" value="1000" />'
    '<input type="hidden" name="filename" value="chbp3su0ex.jpg" />'
    "Choose a JPEG to upload (max 1KB):<br/>"
    '<input name="uploadedfile" type="file" /><br />'
    '<input type="submit" value="Upload File" /></form>'
)
UPLOAD_SOURCE = (
    "&lt;?php $target_path = makeRandomPathFromFilename(\"upload\", $_POST[\"filename\"]); "
    "if(filesize($_FILES['uploadedfile']['tmp_name']) &gt; 1000) ... "
    "move_uploaded_file($_FILES['uploadedfile']['tmp_name'], $target_path); ?&gt;"
)


def _http_item(step, output, status=401):
    return {"step": step, "action": "http_request", "observation": "ok",
            "tool_result": {"ok": True, "output": output,
                            "metadata": {"status": status, "body_sha256": f"s{step}",
                                         "body_bytes_read": len(output)}}}


class TestNatasAuthGuard(unittest.TestCase):
    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas12", "AGkE8uzFTxeoTT2mMst9Xy7PX6guEng")  # 31 位（少首位）
        self.addCleanup(clear_basic_auth)

    def test_three_401_stops(self):
        state = {"challenge": CHALLENGE,
                 "history": [_http_item(1, "401 Unauthorized"),
                             _http_item(2, "401 Unauthorized"),
                             _http_item(3, "401 Unauthorized")]}
        msg = auth_failure(state) or ""
        self.assertIn("401", msg)
        self.assertIn("31", msg)
        self.assertIn("password", msg)

    def test_success_disables_stop(self):
        state = {"challenge": CHALLENGE,
                 "history": [_http_item(1, "401 Unauthorized"),
                             _http_item(2, "401 Unauthorized"),
                             _http_item(3, "<h1>natas12</h1>", status=200)]}
        self.assertIsNone(auth_failure(state))

    def test_two_401_is_not_enough(self):
        state = {"challenge": CHALLENGE,
                 "history": [_http_item(1, "401 Unauthorized"),
                             _http_item(2, "401 Unauthorized")]}
        self.assertIsNone(auth_failure(state))
        self.assertIn("401", auth_hint(state))

    def test_non_natas_never_stops(self):
        state = {"challenge": {"description": "普通 Web 题", "url": "http://t/"},
                 "history": [_http_item(i, "401 Unauthorized") for i in range(1, 5)]}
        self.assertIsNone(auth_failure(state))
        self.assertEqual(auth_hint(state), "")


class TestUploadRouteAndPlaybook(unittest.TestCase):
    def test_upload_page_routes_to_web_upload(self):
        history = [{"action": "http_request", "observation": "ok",
                    "tool_result": {"ok": True, "output": UPLOAD_PAGE,
                                    "metadata": {"status": 200}}}]
        route = classify(CHALLENGE, history)
        self.assertEqual(route["category"], "web-upload")
        self.assertEqual(route["skill"], "file-upload")

    def test_upload_knowledge_matches_and_leads(self):
        store = KnowledgeStore(KNOWLEDGE)
        text = CHALLENGE["description"] + " " + UPLOAD_PAGE + " " + UPLOAD_SOURCE
        hits = [h["id"] for h in store.match_triggers(text)]
        self.assertIn("web-natas-upload-hidden-filename", hits)
        pb = store.playbook(text, category="web-upload")
        self.assertIn("web-natas-upload-hidden-filename", pb["sources"])
        joined = " ".join(pb["steps"])
        self.assertIn("filename", joined)
        self.assertIn("curl", joined)
        self.assertIn("printf", joined)
        self.assertIn("has been uploaded", joined)


class TestNatasUploadExec(unittest.TestCase):
    """确定性上传兜底：只在 natas + multipart 上传表单时触发一次。"""

    def setUp(self):
        from utils.auth import clear_basic_auth, set_basic_auth
        set_basic_auth("natas12", "EAGkE8uzFTxeoTT2mMst9Xy7PX6guEng")
        self.addCleanup(clear_basic_auth)

    def _state(self, output=UPLOAD_PAGE, description=None):
        return {"challenge": {"description": description or CHALLENGE["description"],
                              "url": "http://natas12.natas.labs.overthewire.org/"},
                "history": [_http_item(1, output, status=200)],
                "flag_candidates": []}

    def test_fires_once_and_targets_next_level(self):
        state = self._state(UPLOAD_PAGE + "\n" + UPLOAD_SOURCE)
        decision = upload_exec(state)
        self.assertIsNotNone(decision)
        self.assertEqual(decision["action"], "run_python")
        code = decision["action_input"]["code"]
        self.assertIn("NATAS_UPLOAD_EXEC", code)
        self.assertIn("natas13", code)          # 当前 natas12 → 下一关 natas13
        self.assertNotIn("__NEXT__", code)

        state["history"].append({"step": 2, "action": "run_python", "observation": "ok",
                                 "tool_result": {"ok": True, "output": "", "metadata": {}},
                                 "action_input": decision["action_input"]})
        self.assertIsNone(upload_exec(state))

    def test_not_fired_without_upload_form(self):
        state = self._state("<html><body>plain page</body></html>")
        self.assertIsNone(upload_exec(state))

    def test_not_fired_for_non_natas(self):
        state = self._state(UPLOAD_PAGE, description="普通上传题")
        self.assertIsNone(upload_exec(state))


class _Args(BaseModel):
    model_config = ConfigDict(extra="allow")
    command: str | None = None
    code: str | None = None


class _Tool:
    name = "run_command"
    description = "dummy"
    args_schema = _Args

    def run(self, **kwargs):
        raise AssertionError("不应执行")


class TestDecisionTolerance(unittest.TestCase):
    def _agent(self):
        agent = object.__new__(CtfReactAgent)
        agent.config = SimpleNamespace(agent=AgentConfig(knowledge_enabled=False))
        agent.tools = {"run_command": _Tool()}
        return agent

    def test_action_input_json_string_is_parsed(self):
        agent = self._agent()
        decision = {"thought": "t", "action": "run_command",
                    "action_input": '{"command":"id"}',
                    "experiment": {"change": "x"}}
        agent._validate_decision(decision, [], {})
        self.assertEqual(decision["action_input"], {"command": "id"})

    def test_final_answer_accepts_string_action_input(self):
        agent = self._agent()
        decision = {"thought": "t", "action": "final_answer",
                    "action_input": "结论说明", "final_answer": "natas13pw"}
        agent._validate_decision(decision, [], {})
        self.assertEqual(decision["action_input"], {})

    def test_tool_action_input_string_without_json_is_rejected(self):
        agent = self._agent()
        decision = {"thought": "t", "action": "run_command",
                    "action_input": "not json", "experiment": {"change": "x"}}
        with self.assertRaises(ValueError):
            agent._validate_decision(decision, [], {})

    def test_length_failure_feedback_requires_full_skeleton(self):
        feedback = CtfReactAgent._failure_feedback(
            "LengthFinishReasonError: the length limit was reached", "")
        self.assertIn("不要思考", feedback)
        self.assertIn("action_input", feedback)


if __name__ == "__main__":
    unittest.main(verbosity=2)
