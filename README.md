# CTF-Agent

CTF-Agent 是一个基于 ReAct 思路、LangGraph 状态机和 LangChain LLM 接口的自动化 CTF 解题 Agent 示例项目。它会读取题目描述、URL 或附件路径，让 LLM 在多轮循环中选择工具、观察结果、继续推理，最终输出 Flag 候选或最终答案。

> 仅用于你拥有授权的 CTF 比赛、靶场、教学环境或本地实验环境。请勿用于未授权目标。

## 功能概览

- ReAct 循环：思考 → 行动 → 观察 → 再思考。
- LangGraph 状态机：`think` 节点负责 LLM 决策，`act` 节点负责工具调用。
- 多 LLM 后端：OpenAI API、DeepSeek OpenAI-compatible API、Ollama 本地模型。
- Docker 隔离执行：默认所有命令都在名为 `ctf-target` 的容器中运行。
- 工具系统：统一 `CtfBaseTool` 接口，内置命令执行、Python 执行、nmap、dirsearch、sqlmap、binwalk、strings、图片隐写初查、`bypass_lab`（过滤器绕过求解）、Flag 提交。
- 题型路由：每轮用确定性规则判定题型（web-sql / pwn / crypto / misc …）并推荐技能，不消耗 LLM 调用。
- 知识库起手式：`curated` 条目的 `triggers` 命中后，把 `playbook` 渲染进提示词，让第 1 步就按已验证流程走。
- 技能体系：`skills/<大类>/<技能名>/SKILL.md`，覆盖 web / crypto / misc / reverse / pwn，每个技能都有"最短路径"。
- 事实板与守卫：过滤器源码、响应基线、已试载荷、停滞与"已穷尽"由代码维护；重复动作/停滞会被软拒绝。
- 跨运行历史：`--resume` 或同靶场重跑会加载此前运行，避开已经试过的组合。
- 存档恢复：每轮状态写入 `checkpoints/`，`--resume` 已结束的运行会自动延长预算继续跑。
- 日志调试：控制台和 `logs/` 同时记录思考、动作、观察和错误。

## 项目结构

```text
.
├── agent/                  # Agent 核心循环、提示词、状态定义
├── ctf_tool/               # 所有工具类（含 bypass_lab）
├── utils/                  # 配置、LLM、Docker/SSH、日志、checkpoint
│   ├── facts.py            # 事实板：过滤器/响应基线/已穷尽/停滞
│   ├── prior.py            # 跨运行历史（resume / 同靶场重跑）
│   ├── router.py           # 题型路由（确定性，无 LLM 调用）
│   ├── skill_ext.py        # 技能自带分析器（detectors.py）加载器
│   └── knowledge.py        # 知识库：触发器 + 起手式
├── skills/                 # 技能：skills/<大类>/<技能名>/SKILL.md
│   ├── ctf-web/            #   9 个 Web 技能
│   ├── ctf-crypto/         #   RSA 基础
│   ├── ctf-misc/           #   取证/隐写
│   ├── ctf-reverse/        #   静态逆向
│   └── ctf-pwn/            #   二进制基础
├── tests/                  # 离线测试（含真实失败日志回归语料）
├── cli/                    # 命令行入口
├── logs/                   # 日志目录
├── checkpoints/            # Agent 存档目录
├── attachments/            # 题目附件目录
├── knowledge/              # curated（可检索/可执行）+ candidates（待复核）
├── config.json             # 本地模型配置（无密钥）
├── config_template.json    # 配置模板
├── requirements.txt
├── Dockerfile
└── README.md
```

## 1. 安装 Python 依赖

建议 Python 3.10+，示例使用虚拟环境：

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Windows PowerShell：

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## 2. 构建并启动工具容器

构建镜像：

```bash
docker build -t ctf-agent-env .
```

启动容器，容器名必须与配置中的 `ctf-target` 一致：

```bash
docker run -d --name ctf-target \
  --cap-add=NET_ADMIN \
  -v "$PWD:/work" \
  ctf-agent-env
```

如果你需要让容器访问本地靶场服务，可按实际情况改为 `--network host`（Linux 可用）或使用 Docker Compose 自建网络。

## 3. 配置 LLM

项目自带 `config.json`，默认使用本地 Ollama：

```json
{
  "llm": {
    "provider": "ollama",
    "model": "llama3.1",
    "api_base": "http://localhost:11434"
  }
}
```

启动 Ollama 并拉取模型：

```bash
ollama pull llama3.1
ollama serve
```

OpenAI 配置示例见 `config_openai_example.json`，复制为 `config.json` 并填入自己的密钥：

```json
{
  "llm": {
    "provider": "openai",
    "model": "gpt-4.1-mini",
    "api_key": "YOUR_OPENAI_API_KEY",
    "api_base": "https://api.openai.com/v1"
  }
}
```

DeepSeek 配置示例见 `config_deepseek_example.json`：

```json
{
  "llm": {
    "provider": "deepseek",
    "model": "deepseek-chat",
    "api_key": "YOUR_DEEPSEEK_API_KEY",
    "api_base": "https://api.deepseek.com"
  }
}
```

任何 OpenAI 兼容接口（SiliconFlow、DeepSeek 等）都能用。可选字段：

```json
{
  "llm": {
    "provider": "deepseek",
    "model": "Qwen/Qwen3-14B",
    "api_key": "sk-xxx",
    "api_base": "https://api.siliconflow.cn/v1",
    "max_tokens": 8192,
    "thinking": true,
    "extra_body": {}
  }
}
```

- `thinking: true` 会开启推理/思考模式：Qwen 系列自动加 `chat_template_kwargs.enable_thinking`，其它模型加 `thinking`；
- `json_mode: true` 强制 JSON 输出（`response_format={"type":"json_object"}`），小模型强烈建议开，避免"未找到 JSON 对象"；
- `extra_body` 可写任意额外请求字段，优先级高于 `thinking` 自动生成的字段。

针对小模型（如 Qwen3-14B）的适配（`agent` 段）：

```json
{
  "agent": {
    "decision_use_thinking": true,
    "rate_limit_retries": 3,
    "rate_limit_backoff": 15.0
  }
}
```

- `decision_use_thinking: true`（默认）：决策思考默认**开启**；当一次决策硬失败疑似由思考引起（超长 / JSON 污染 / 限流）时，
  自动向下一轮注入 `/no_think` 降级重试——思考在难题上能帮推理，但结构化的 JSON 决策在"有害"时自适应关掉最稳。
- `rate_limit_retries` / `rate_limit_backoff`：429/TPM 限流时退避重试，**不计入"纠错重试"**，避免整轮因限流判死。
- `tool_call_caps`：通用工具调用上限（防小模型死循环）。默认 `bypass_lab:3, dirsearch_scan:2, sqlmap_check:2, strings_search:3, read_skill:6, search_knowledge:6`；`http_request`/`run_command`/`run_python` 不设上限。可在 `agent.tool_call_caps` 覆盖。
- `llm.json_mode: true`：强制 JSON 输出（`response_format={"type":"json_object"}`），根治"未找到 JSON 对象"。
- 小模型 + 长思考是 TPM 超限的主因：限流时自适应降级为非思考，实测一次决策 0.7s、5 token、0 推理 token。

### 小模型（Qwen3-14B）适配清单

固定用 14B 时，所有"思考/上下文/提示词"都按小模型优化：

1. **提示词精简 + 信息前置**：把"当前该做什么（题型路由 / 起手式 / 已知事实）"放最前，规则压缩为 10 条（小模型跟不上 19 条长规则）；技能目录不再整段倾倒。
2. **上下文瘦身**：历史 8 步、observation 700 字符、thought 400、工具 schema 只留 `参数名:类型`、事实板 1600 字符 —— 提示词从实测 18.8k token 降到 ~4.8k（约 -75%），大幅缓解 TPM 限流。
3. **JSON 模式**：`response_format=json_object` 强制合法 JSON，根治解析失败。
4. **自适应思考**：默认开，超长 / JSON 污染 / 限流时自动 `/no_think`。
5. **限流退避重试**：429/TPM 带 15s 退避，不计入致命纠错次数。
6. **确定性守卫**（不依赖模型判断）：静态入口识别、最小闭合符对照、WAF 拦截页不算成功 union、bypass_lab 连续调用拦截、过度双写 load_file 拦截。
7. **知识库兜底**：隐藏入口 / 正则 WAF / 报错函数回退等硬题条目，命中即注入"起手式"。

不要把真实 API Key 提交到 Git。

## 4. 运行示例

Web 题目：

```bash
python cli/main.py --url http://example.com --question "这是一个授权 CTF Web 题，请尝试找到 flag。"
```

附件题目：

```bash
cp /path/to/challenge.png attachments/
python cli/main.py --file attachments/challenge.png --question "图片隐写题，找出 flag。"
```

从题目文件读取：

```bash
python cli/main.py --question-file question.txt --url http://challenge.local
```

启用 DEBUG 日志：

```bash
python cli/main.py --url http://example.com --debug
```

限制最大步数：

```bash
python cli/main.py --url http://example.com --max-steps 10
```

从 checkpoint 恢复：

```bash
python cli/main.py --resume checkpoints/run_20250101_120000.json
```

恢复时的行为：

- 如果存档已经结束（跑满步数或决策失败），会**自动延长步数预算继续跑**（默认 +20），而不是立刻又结束；
- 续跑写入**新存档**（`*_resume_<时间>.json`），旧的失败日志原样保留；
- 默认加载最近 3 次**同一靶场 URL** 的运行记录，把其中"已试过且响应未变"的动作带进事实板与守卫，
  避免重复踩坑：`--prior-runs 5` 调整数量，`--no-prior` 关闭。

## 5. 工具说明

所有工具都继承 `ctf_tool.base.CtfBaseTool`，具有统一字段：

- `name`：工具名，LLM 调用时使用。
- `description`：工具自然语言描述。
- `args_schema`：Pydantic 参数 schema。
- `run(**kwargs)`：执行逻辑，返回 `ToolResult`。

内置工具：

| 工具名 | 说明 |
|---|---|
| `run_command` | 在 Docker 容器内执行 shell 命令 |
| `run_python` | 在 Docker 容器内执行 Python 代码 |
| `bypass_lab` | 过滤器绕过求解（纯本地，不联网）：已知黑名单与替换语义时生成“过滤后仍等价”的 payload（双写、注释拆分），或验证某个 payload 过滤后真正到达后端的字符串 |
| `nmap_scan` | nmap 端口和服务扫描 |
| `dirsearch_scan` | Web 目录爆破 |
| `sqlmap_check` | SQL 注入检测 |
| `file_inspect` | 文件类型、大小、哈希识别 |
| `binwalk_analyze` | binwalk 分析和提取 |
| `strings_search` | strings 查找可见字符串 |
| `image_stego_check` | exiftool、zsteg、steghide 图片隐写初查 |
| `submit_flag` | 模拟或 CTFd API 提交 Flag |

添加新工具时，在 `ctf_tool/` 中新增类，并在 `ctf_tool/registry.py` 注册即可。

## 6. CTFd 提交配置

默认是模拟提交：

```json
"ctfd": {
  "enabled": false,
  "api_url": "",
  "api_token": "",
  "validate_ssl": true
}
```

如需接入 CTFd：

```json
"ctfd": {
  "enabled": true,
  "api_url": "https://ctfd.example.com",
  "api_token": "YOUR_CTFD_TOKEN",
  "validate_ssl": true
}
```

LLM 调用 `submit_flag` 时需要提供 `challenge_id`。

## 7. 常见问题

### Docker 环境检查失败

确认容器存在且正在运行：

```bash
docker ps
docker start ctf-target
```

### 容器内找不到附件

默认启动命令会把当前项目目录挂载到容器 `/work`。请把附件放到 `attachments/`，并使用相对路径：

```bash
python cli/main.py --file attachments/a.zip --question "分析附件"
```

### dirsearch / zsteg 构建失败

不同系统源可能有差异。可以进入容器手工安装：

```bash
docker exec -it ctf-target bash
pip install dirsearch
gem install zsteg
```

### LLM 输出不是 JSON

换一个指令遵循能力更强的模型，或在 `agent/prompts.py` 中收紧提示词。当前代码会尝试从 Markdown 代码块中容错提取 JSON。

## 8. 事实板、题型路由与动作守卫（P0）

**题型路由**（`utils/router.py`，不消耗 LLM 调用）：每轮根据题目描述、附件扩展名和最近观察，
给出 `category / skill / confidence / evidence`。支持 `web-sql`、`web-file-inclusion`、`web-upload`、
`web-deserialization`、`web-command-injection`、`web-ssrf`、`web-xss`、`web-auth`、`pwn`、`reverse`、
`crypto`、`misc` 十二类。

**知识库起手式**（`utils/knowledge.py`）：`curated/` 条目的 `triggers` 命中后，把它的 `playbook`
去重合并成"起手式"注入提示词，并附带 `budget`（预计几步内完成）。所以第 1 步就能看到
"先记判据 → sleep 定注入点 → bypass_lab 求 payload → union 导出 → load_file 读源码"这样的流程。

**事实板**（`utils/facts.py`，代码维护、不靠模型自述）：

- 只收集客观数据：过滤器源码、响应指纹/基线、已试载荷、"已穷尽"、停滞步数、跨运行历史；
- **题型专属结论由技能提供**：技能目录可选放 `detectors.py`，`utils/skill_ext.py` 只在
  当前路由/已加载技能命中时加载它，把结论合并进事实板渲染（示例见
  `skills/ctf-web/sql-injection/detectors.py`，用于推断"可用闭合符是 `'` 还是 `"`"）。

- 从响应中自动提取泄露的过滤器源码（`$blacklist = array(...)` + `str_ireplace` 语义）；
- 记录候选注入点、目标响应基线（`body_sha256`）以及每个已试载荷是否产生过新响应；
- 统计“距离最近一次新的目标响应已经过去多少步”，超过阈值时在提示词里给出停滞告警。

配套的动作守卫会拒绝两类决策：最近窗口内重复执行同一动作同一参数；以及进入停滞状态后继续跑
`dirsearch_scan` / `nmap_scan` / `sqlmap_check`，或本轮 `experiment.change` 与上一步相同。

`config.json` 可调参数（`agent` 段，缺省值如下）：

```json
"agent": {
  "max_steps": 40,
  "thought_max_chars": 500,
  "decision_retries": 2,
  "policy_retries": 2,
  "facts_enabled": true,
  "facts_max_chars": 1800,
  "history_limit": 12,
  "repeat_window": 8,
  "stagnation_threshold": 4,
  "prior_runs": 3,
  "resume_extension": 20
}
```

`decision_retries` 只用于“JSON/结构写坏了”的重试；重复动作、停滞这类**策略拒绝**走独立的 `policy_retries`，
用针对性提示让模型换变量；即使模型连续不听话，达到上限后也会放行该决策，**不会终止整轮运行**。

`bypass_lab` 的典型用法（已知过滤器源码后，先求解再发请求）：

```json
{
  "blacklist": ["select", "union", "flag", "or", "ro", "where"],
  "target": "admin'or'1'='1'#"
}
```

返回候选 `admin'oorr'1'='1'#`，并给出过滤后真正到达 SQL 的字符串。

离线测试（不需要靶场、不需要 LLM、不需要 Docker）：

```bash
python -m unittest discover -s tests -v
```

其中 `tests/test_replay_log.py` 直接用 `checkpoints/run_20261117_202826.json` 这段真实失败轨迹做回归，
验证事实板仍能提取第 3 步的过滤器、重复动作会被拒绝、停滞时不能再转去扫描。

## 9. 安全边界

本项目默认把命令限制在 `ctf-target` 容器中执行，但工具本身仍具备网络探测和漏洞检测能力。请务必只在授权范围内使用，并根据比赛规则控制扫描频率和强度。
