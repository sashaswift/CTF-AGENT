# 本地 CTF 学习知识库

技能回答“怎样验证”，知识库记录“什么条件下观察到了什么”。当前使用本地关键词检索，无需向量数据库或额外在线服务。

## 运行机制

1. Agent 每轮根据题目描述和最近线索检索 `curated/`，最多取三条。
2. 模型可调用 `search_knowledge` 搜索；`include_candidates=true` 可查询待复核案例。
3. 遇到新现象或失败经验时，模型可调用 `record_knowledge`，提供标题、分类、经验、适用条件和证据步骤。
4. 程序检查证据编号确实来自本次已完成的实验。技能读取、知识检索不能作为实验依据。
5. 每次运行结束还会自动保存最后一次实验的复盘索引，即使没有解出题目也能回看。它不判断“新型漏洞”，只记录可能需要学习的情况。

新记录保存在 `candidates/`，默认检索不使用它们。相同内容通过摘要去重并合并来源。记录保留 checkpoint 文件名、步骤编号和观察摘要哈希，不直接复制完整响应、命令或请求头。文本会尝试遮蔽常见凭据及 flag，分享前仍需人工检查。候选目录默认不提交 Git。

## 条目 schema（v2）

`curated/*.json` 支持两组字段：

**基础字段**（人读）

```json
{"id": "...", "title": "...", "category": "web-sql", "tags": ["..."],
 "lesson": "条件 → 观察 → 结论", "applicability": "适用/不适用边界", "status": "curated"}
```

**可执行字段**（喂给 agent）

| 字段 | 作用 |
|---|---|
| `triggers` | 强条件正则。命中即表示"场景已成立"（如 `str_ireplace`、`\\\\.phps`），比中文分词可靠 |
| `playbook` | 有序步骤，≤6 步，直接渲染进提示词的"起手式" |
| `skill` | 建议先加载的技能名（需存在于 `skills/`） |
| `budget` | 该流程的步数上限，给模型"几步内该收"的信号 |

匹配顺序：`triggers` 命中（强信号）→ 题型类别兜底 → 原有词项检索（仅作参考资料）。
只有 `curated/` 参与触发器与起手式；`candidates/` 永远不会变成执行指令。

## 复核并提升

检查对应 checkpoint：实验是否有正常/异常对照？结论是否符合输出？版本、编码、会话等限制是否写清？必要时先编辑候选 JSON 修正结论，然后运行：

```powershell
.venv/Scripts/python.exe -m utils.knowledge <候选ID> --note "已在何种条件下复现，仍有哪些限制"
```

这会复制到 `curated/`，之后默认可检索。模型没有提升知识的工具。引用了实验步骤不代表结论已经正确；不能用待验证案例自动生成新的执行指令。

## 扩展

可以添加人工整理的 `curated/*.json`。建议一条只解释一个条件或经验，并尽量补齐
`triggers`（强条件）、`playbook`（≤6 步）、`skill`、`budget`，这样它才会进入"起手式"。
技能按大类放在 `skills/<大类>/<技能名>/SKILL.md`，当前覆盖 web / crypto / misc / reverse / pwn。

配置 `agent.knowledge_enabled=false` 可关闭自动检索、记录及知识工具；`agent.knowledge_dir` 默认是相对项目启动目录的 `knowledge`。纠正重试默认 `agent.decision_retries=2`，简短推理限制 `agent.thought_max_chars=500`，模型输出预算 `llm.max_tokens=2048`。

知识库是可回溯的学习笔记，不是模型训练。它有助于复用实验方法，不能保证自动解决陌生题目。
