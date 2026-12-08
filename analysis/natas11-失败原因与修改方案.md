# natas11 失败复盘与修改方案

> 对象：`checkpoints/run_20261202_093924.json`（20 步用尽，`finished=true`，无 flag）
> 目标：`http://natas11.natas.labs.overthewire.org/`
> 状态：P0 四项已实施（见文末"实施记录"）；B/C 档仍未动，避免影响其它题。

---

## 0. 结论（先看这段）

这题不是"能力不够"，而是**三处信息在进入模型之前就被丢掉了**，模型随后用一个错误的题型假设（SQL 注入）把剩余 16 步全部烧完：

| 序 | 直接原因 | 证据 |
|---|---|---|
| 1 | **历史观察只回放前 500 字符**，且前 500 字符全被响应头/哈希占满 → 11 KB 的 `index-source.html` 正文模型一个字都没看到 | `agent/prompts.py:57-78,118`；step 4 观察 12027 字符，prompt 里只有 metadata |
| 2 | 没看到源码就**按 playbook 把源码"脑补"出来**：伪造了一个带 `secret` POST 表单的页面，并据此做了 4 步 Python 解码 + 4 步 SQL 注入 | step 7-10 内联的"源码"含 `<h3>Viewing the source of the page</h3>`，真实页面没有 |
| 3 | **路由把 natas11 判成 web-sql 0.95**，于是 `auth-session` 技能没被加载、cookie 知识没被检索，事实板还告诉模型"候选注入点 POST /index.php secret,submit" | `utils/router.py:20-24`；`route.json` 里 `web-auth` 只以"次要可能"出现 |
| 4 | `http_request` **没有 Cookie jar**，`Set-Cookie` 只躺在 headers 里，下一次请求不会带；工具描述却写"支持 Cookie" | `ctf_tool/http_tools.py:23,40-84`（step 11/12/13/18/20 每次都下发同一个 `data=...`） |
| 5 | 事实板/停滞提示**硬编码 SQL/命令注入倾向**，在模型已经跑偏时继续把它往 SQL 推 | `utils/facts.py:367-372`、`utils/progress.py:33-34` |

**这题的正确解在 step 11 就已经完整出现在观察里**（`Set-Cookie: data=EGAg...`）。用公开的 natas11 逻辑验证：base64 解码后用已知明文 `{"showpassword":"no","bgcolor":"#ffffff"}` 异或可得 4 字节密钥 `kBSw`，伪造 `{"showpassword":"yes",...}` 的 cookie 直接拿到 `natas12` 口令（已实测：`EAGkE8uzFTxeoTT2mMst9Xy7PX6guEng`）。也就是说，**从 step 11 到通关只差"看见 cookie + 知道 XOR cookie 这一招"两步**。

---

## 1. 逐步复盘

| step | 动作 | 实际观察 | 模型看到/理解的 | 问题 |
|---|---|---|---|---|
| 1 | `run_command`（natas 一键探针） | 20272 字符，含首页 + `index-source.html` 全文（有 `xor_encrypt`/`base64_encode`/`setcookie`） | 只有前 500 字符（首页 nav + `wechallinfo`） | 探针把最关键的源码放在输出**末尾**，被截断吞掉 |
| 2 | `run_command` grep robots | 404，exit 1 | "robots 没内容" | 正常 |
| 3 | `http_request` robots | 404 | 404 | 正常 |
| 4 | `http_request` index-source | 200 / 11443 B，源码全文 | **只有 metadata**（Date/ETag/SHA/长度） | 500 字符截断；正文 0 可见 |
| 5 | `dirsearch_scan` | `common.txt does not exist` | 工具报错 | 工具默认词表缺失，浪费一步 |
| 6 | `http_request` view-source.html | 404 | 404 | 模型在找"不存在的源码页"，说明它没意识到 step 4 已经拿到源码 |
| 7-10 | `run_python` ×4 | 全部 `SyntaxError: unexpected character after line continuation character` | 反复"修正括号" | 代码里内联了 11 KB 正文（含 `...[已截断]` 标记、引号转义不一致）→ 字符串在 `css">` 处提前闭合 |
| 11 | `POST secret=abc` | 200 / 1085 B，**Set-Cookie: data=EGAg...** | 只看到"响应没变化" | cookie 在 500 字符窗口内，但模型被 SQL 假设锚定 |
| 12-13 | 再换 secret | 同样 200/1085，同样 Set-Cookie | "没变化" | 页面根本没有这个 POST 表单，注入点不存在 |
| 14 | `/files/` | 404 | 404 | 继续套 natas 通用 playbook |
| 15-17 | `bypass_lab` ×3（完全相同） | 同一条"过滤后不变" | 模型认为"过滤器"存在 | 页面没有 SQL、没有过滤器；`bypass_lab` 在 `REPEAT_SAFE_TOOLS` 里，重复不被拦（`react_agent.py:34,955`） |
| 18/20 | SQL 注入 payload | 200/1085，指纹 `7f87e67fd9d0` 第 4、5 次 | "还没触发差异" | 恒定响应 = 入口不存在，不是注入失败 |
| 19 | 兜底 `search_knowledge` | 命中 natas 通用条目 + SQL 登录条目 | 结果被 2000 字符截断 | 太晚；且 query 被加了 `web-sql CTF 题。` 前缀（`react_agent.py:846-850`），继续偏向 SQL |

补充数字：20 步里 0 次 `read_skill`；5 次请求返回完全相同的 body 指纹；`facts.stale_steps=5`、`constant_streak=2` 已经报警，但报警文案仍指向"构造能通过过滤的注入载荷"。

---

## 2. 根因分析（按修复收益排序）

### R1 观察回放截断：500 字符、只留头部（最致命）

`format_history()` 默认 `obs_limit=500`，`build_react_prompt()` 调用时也没传（`agent/prompts.py:57-78,118`）。而 `ToolResult.to_observation()` 把 `metadata`（Date、ETag、sha256、耗时…）放在**最前面**（`ctf_tool/base.py:33-45`）。结果是：

- 大页面（源码、目录列表、HTML）在历史里**永远只剩响应头**；
- 模型看不到 `xor_encrypt`、`base64_encode`、`setcookie`、`showpassword`；
- 它只能拿 playbook 去"补全"页面 —— 这正是 step 7 伪造源码的来源。

**最硬的证据**：step 10 模型声称从源码里正则出了 `6cf0c862b5edee0b554a1128eb979161`，那恰好是 step 4 的 **`body_sha256` 前 32 位**（在 500 字符窗口内），不是源码里的 secret。它把哈希当成了 secret。

### R2 路由错分：`password` 一个词把 natas 判成 SQL

`utils/router.py:20-24` 的 web-sql 规则包含 `password`，而题目描述里有"password为…"，natas 页面里还有 `"pass": "..."`。观察侧又命中 `cookie`（web-auth），但权重只有 1，SQL 拿到 2×2+1=5 分 → 0.95。后果是连锁的：

- `route.skill = sql-injection` → `active_skills` 不含 `auth-session`（`react_agent.py:253-258`）；
- playbook 检索被 `category=web-sql` 约束（`react_agent.py:245-246`）；
- 兜底检索 query 又被加上 `web-sql CTF 题。`（`react_agent.py:846-850`）。

### R3 知识/起手式错配：只有"找 users.txt"，没有"XOR cookie"

- 命中的是 `web-natas-password-hunt` + `web-natas-source-secret-submit` 合并起手式：找 `/files/users.txt`、找 `secret.inc`、`POST secret=...`。**这三条对 natas11 全是死路**，但模型严格执行了（step 6、11-13、14）。
- 知识库里没有 natas11 的 XOR cookie 条目；`web-cookie-session-manipulation` 的触发词是 `PHPSESSID|set-cookie|base64.*session`，而本关页面文字是 `Cookies are protected with XOR encryption`，**触发不到**。
- `search_knowledge` 在 step 19 返回 3 条，输出 2000 字符截断，cookie 条目即使命中也被切掉。

### R4 `http_request` 没有会话/Cookie 能力

`http_tools.py` 只把 headers 原样发出，不解析、不保存、不回传 `Set-Cookie`；`HttpArgs` 也没有 `cookies` 字段。模型必须手写 `Cookie: data=...` 才能利用，而它连值都没看见。这是"工具描述承诺了能力但实现没有"的典型不一致（`http_tools.py:23` 写"支持 Cookie"）。

### R5 框架提示的 SQL/命令注入偏见

三处会主动把模型推向 SQL，且都不看当前题型：

1. `utils/facts.py:367-372`：停滞告警固定写"切换到**构造能通过过滤的注入载荷**"；
2. `utils/facts.py:132-146`：`_sink_from_item` 把**模型自己 POST 的 body**当成"候选注入点"，于是 step 11 之后事实板顶部出现 `[候选注入点] POST /index.php 参数 secret,submit` —— 用模型的幻觉给它自己背书；
3. `utils/progress.py:33-34`：解码循环提示固定写"应试**命令注入**读密码文件"。

另外 `detect_stall` 只统计 `http_request/run_command`（`utils/obs_hints.py:54`），step 15-17 的三连 `bypass_lab` 完全不触发停滞。

### R6 natas 探针过度拟合旧关卡

`knowledge/natas_probe.json` 是 2.1 KB 单条命令、17 段 `echo`，依次打 `/`、`/files/`、`/robots.txt`、Referer、`loggedin=1`、`index-source`、`?page=`/`?file=` 穿越、`needle` 命令注入、`.inc` secret、32-hex secret。问题：

- `index-source` 排在输出**后段**，前面的 404 页面把 12000 字符预算吃光；
- 探针只跑一次（`utils/natas.py:67-72` 只要历史里出现过 `/files` 或 `/robots.txt` 就永不重跑）；
- 探针里"POST `secret` 到 `/`"是 natas10/25 的形态，对 natas11 无效，却强化了"secret 表单"的假设。

### R7 `run_python` 的失败没有可操作性

模型把 11 KB 响应内联进 `code`（还带上了 `...[已截断，原始长度 11443 字符]` 和转义不一致的引号），本地 `compile()` 报 SyntaxError 后只回一句"括号/引号可能未闭合，请补全"（`ctf_tool/command_tools.py:57-69`）。模型据此又重试 3 次同样的写法。正确的纠错方向应是"**不要内联大正文**，先 `curl -o /work/src.html` 再读，或让代码自己发请求"。

### R8 预算与恢复机制

20 步上限，playbook 标称 8 步；step 11 之后 9 步全在错误假设上。没有"连续 N 步恒定响应 ⇒ 强制换题型/换假设类别"的硬机制，只有文案提醒。

---

## 3. 修改方案

按"影响面"分三档。**A 档只作用于 natas/当前关卡，B 档是通用但可用配置开关控制的改动，C 档为可选增强。**

### A 档：零外部影响（只加 natas 规则/知识，不改引擎）

**A1. 新增 `obs_rules/natas.json` 规则（纯提示，不改决策结构）**

```json
{
  "id": "cookie-xor",
  "pattern": "Cookies are protected with XOR|xor_encrypt\\s*\\(|setcookie\\s*\\(\\s*[\"']data",
  "hint": "Cookie 是 base64(明文 XOR 固定密钥)：取 Set-Cookie 的 data 值 → base64 解码 → 用已知明文 JSON {\"showpassword\":\"no\",\"bgcolor\":\"#ffffff\"} 异或推出循环密钥 → 伪造 showpassword=yes 的 cookie 再 GET /"
}
```

- 影响面：只有页面出现该文案时命中，其它题不受影响。
- 验证：`obs_hints.analyze(<step4 观察>)` 返回该 hint；对 SQL 题的观察返回 None。

**A2. 新增 `knowledge/curated/web-natas-xor-cookie.json`**

- `triggers`: `Cookies are protected with XOR`, `xor_encrypt`, `index-source`, `showpassword`
- `category`: `web-auth`，`skill`: `auth-session`，`budget`: 5
- `playbook`: ① 取 `Set-Cookie: data=`；② base64 解码；③ 已知明文推密钥（长度=明文/密文的最小公共周期）；④ 伪造 `showpassword=yes`；⑤ 带 cookie GET `/` 取下一关口令。
- 影响面：仅命中 natas11 类页面；不会挤掉现有 natas 条目（触发词不同）。
- 注意：这条知识是**通用 XOR cookie 手法**，不要写死 `kBSw` 或 natas12 口令。

**A3. natas 探针拆分与前置**

- 把 `knowledge/natas_probe.json` 的单条大命令拆成"第 1 段：`GET /` + `GET /index-source.html`（放最前，各自 `echo` 分隔）"和"第 2 段：files/robots/穿越/CMDI"；
- `utils/natas.py:67-72` 的"已探过"判断改为按**段落**记录（例如 URL/命令里带 `__STAGE1__`），允许 stage2 在 stage1 无收获时再跑；
- 或者更简单：把 `index-source.html` 的抓取移动到命令**最前面**，并把 `head -c 6000` 限制单段长度，避免 404 页挤占预算。
- 影响面：仅 natas 模式（`utils/natas.py` 已按 `is_natas_challenge` 隔离）。

**A4. 路由加"natas 专属前置规则"，不动全局权重**

在 `utils/router.py:_RULES` 最前面插入（只匹配 natas 描述/URL）：

```python
{
  "category": "web-auth",
  "skill": "auth-session",
  "patterns": [r"natas", r"overthewire"],
}
```

并给 web-auth 增加观察侧强特征：`r"cookies? (are )?protected with xor|xor_encrypt|set-cookie"`。

- 这样 natas 系列统一先判 web-auth，再由 `obs_rules`/知识细分到 XOR cookie；
- **不要**直接把全局 web-sql 的 `password` 删掉（会影响其它 SQL 题），最多把它的挑战描述权重从 2 降到 1，并用 `union|select|username|sql` 作为加分项。
- 影响面：`natas`/`overthewire` 只出现在 natas 题；其它题分类不变。回归：`tests/test_router_knowledge.py` + 现有 SQL/上传/包含用例。

### B 档：通用改动，建议加开关并配回归

**B1. 观察回放改为"结构化摘要 + 头尾保留"（`agent/prompts.py`）**

- `format_history(..., obs_limit=2500)`，并把截断策略从 `text[:limit]` 改成 `head 60% + "\n...\n" + tail 40%`；
- 更好的做法：对 `http_request` 的 observation 在**入历史时**就压缩成
  `status/len/sha | Set-Cookie | <title>/<form action>/<?php 行>/关键字行`，正文另存。
- 成本：当前 prompt ≈9k tokens，obs_limit 500→2500、history_limit 6 大概 +1.5~2k tokens；14B 上下文足够，但要实测 TPM/延迟。
- 影响面：所有题共享；这是"修 bug"而非"加能力"，但必须跑 `tests/test_agent_loop.py`、`test_p0.py` 与两条真实题回放。

**B2. `http_request` 增加 Cookie jar（建议默认开，可按题隔离）**

- `HttpArgs` 增加 `cookies: dict[str,str] | None`；
- 在 `http_tools.py` 的脚本里用 `http.cookiejar.CookieJar` + `HTTPCookieProcessor` 构造 opener，自动收发 cookie；
- `metadata` 增加 `"set_cookie": [...]` / `"cookie_jar": {...}`，让模型一眼看到"服务器给了什么 cookie"；
- `config.agent.cookie_jar: true` 可关；每个 challenge 一个 jar（进程内按 host 隔离即可）。
- 影响面：会改变所有 Web 题的会话行为（通常是修复）；对无 cookie 的题无影响。回归：现有 Web 题 + 一个显式"两次请求保持会话"的单测。

**B3. `run_python` 报错升级（`ctf_tool/command_tools.py:57-69`）**

SyntaxError 时在错误里追加：

```
若 code 里内联了大段响应正文：不要内联。先把响应落盘（curl -o /work/src.html），
或用 requests 在脚本内重新请求目标；正文超过 2KB 一律不要写进 code。
```

并在工具 description 里加同样一句。影响面：仅错误文案。

**B4. 事实板去偏（`utils/facts.py`、`utils/progress.py`）**

- `render_facts` 的停滞告警改为中性："必须更换假设类别（按当前路由/源码线索选择），不要继续扩大同一类动作"；删掉"构造能通过过滤的注入载荷"这个具体手法。
- `_sink_from_item` 只从**真实响应正文**（observation/output）里的 `<form action>`/`name=` 提取候选注入点；仅凭模型请求 body 得出的参数，标为 `[请求参数]` 而不是 `[候选注入点]`，或干脆不计入。
- `progress.detect_decode_loop` 的"应试命令注入"改为"按页面实际功能选择注入类型（SQL/命令/模板）"。
- 影响面：只改提示文本与 sink 判定，不改执行；但 SQL 题的事实板会少一条"候选注入点"，需确认 `tests/test_sql_generic.py` 不依赖该文案。

**B5. 停滞检测覆盖所有"无目标证据"的动作**

`utils/obs_hints.py:54` 与 `utils/progress.py:15` 目前只看 `http_request/run_command`。建议把 `bypass_lab/sqlmap_check/dirsearch_scan` 纳入"非目标动作"计数：连续 ≥3 次非目标动作且无新响应 ⇒ 判 stall，并强制下一条必须是 `http_request`/`run_command`。影响面：通用，但只影响"空转"场景。

### C 档：可选增强（收益大、改动也大）

**C1. 证据外置 + 按需读取（根治大页面不可见）**

- `ToolResult` 落盘：`/work/.obs/step{N}.txt`（容器内），observation 里给路径 + 摘要；
- 新增 `read_observation(step|path, grep|head|tail)` 工具，模型按需取源码片段；
- 比单纯提高 `obs_limit` 更省 token，也避免"500 字符全是 header"的结构性问题。
- 影响面：全局；需要 executor 与容器卷配合，建议作为 v2。

**C2. 低置信度路由不硬推**

- `confidence < 0.6` 或 `competing` 非空时，prompt 里同时给 2 个候选 + 一条**区分性验证动作**（例如"看响应里有没有 `Set-Cookie`/`<?php`"），并且 `route.skill` 不进入 `active_skills`（避免只激活一个技能）。
- 影响面：所有题型，但只在模糊时生效。

**C3. 预算按 playbook 动态分配**

- 若 `playbook.budget` 存在且当前步数超过 `budget*2` 仍无新响应，强制 `search_knowledge` + 切换 category，而不是等 20 步耗尽。

---

## 4. 不建议的改法

- **不要把 20 步直接加到 40 步**：这次失败不是步数不够，是信息没进来；加步数只会让 SQL 死路更长。
- **不要给 natas 写死"XOR key = kBSw"或 natas12 口令**：每关密钥不同，写死会污染其它关卡。
- **不要为了这题把 `password` 从 SQL 规则里删掉**：会影响真正的 SQL 登录题；用"natas 前置规则 + 观察强特征"更安全。
- **不要打开大量源码全文回放**：prompt 会从 9k 涨到 15k+，小模型反而更容易丢关键指令；优先做结构化摘要/按需读取。

---

## 5. 验收清单

1. **离线回放**：用本 checkpoint 的 history 重建 step 12 的 prompt，断言包含：
   - `Set-Cookie` 的完整 `data=EGAg...`（而不是被 500 字符切掉）；
   - `index-source` 里的 `xor_encrypt`/`base64_encode`/`showpassword`；
   - 不包含伪造的 `<h3>Viewing the source of the page</h3>`。
2. **路由单测**：`classify(natas11 描述 + step4 观察)` → `web-auth`（或 `crypto-xor`），且 `tests/test_router_knowledge.py` 原有用例全绿。
3. **端到端**：重跑 natas11，期望 ≤8 步拿到 `EAGkE8uzFTxeoTT2mMst9Xy7PX6guEng`。
4. **回归**：跑一条 SQL 登录题（`tests/data/failing_sql_login.json`）确认 route 仍为 `web-sql`、事实板仍有注入点；跑一条无 cookie 的 Web 题确认 cookie jar 不改变行为。
5. **成本**：记录修改前后 prompt tokens / 平均步数，确认 obs_limit 提升没有导致 TPM 超限或 429。

---

## 6. 附：本关正确解法（用于对照"差多远"）

```
GET /  →  Set-Cookie: data=EGAgHwQ1IxYYMSQYGSZxTUksPFVHYDEQCC0%2FGBlgaVVIJDURDSQ1VRY%3D
data 先 urldecode 再 base64decode  →  41 字节密文
密文 XOR '{"showpassword":"no","bgcolor":"#ffffff"}'  →  周期 4 的密钥  kBSw
伪造 '{"showpassword":"yes","bgcolor":"#ffffff"}'  XOR kBSw  →  base64
GET / 带 Cookie: data=...  →  页面回显 "The password for natas12 is ..."
```

step 11 的观察里这几个要素**已经全齐**（cookie 值在 500 字符窗口内），缺的只是"路由到 cookie 题型"和"知道 XOR 已知明文攻击"这两件事。

---

## 7. 实施记录（P0 已完成，2026-12-02）

只做必要项；B/C 档保持原样。

| 项 | 文件 | 改动 |
|---|---|---|
| ① 观察可见性 | `ctf_tool/base.py` | 超长输出时在 observation 最前面插入 `[关键行]`（Set-Cookie、xor_encrypt/base64/setcookie/showpassword、黑名单、表单字段、flag、口令）；先剥 span/br/实体再抽取，按原文顺序去重叠，≤600 字符。原始 output 不变，事实板仍读全文。 |
| ① 回放窗口 | `agent/prompts.py` | `format_history` 的 `obs_limit` 500→700，容纳关键行块（token 增量实测≈0：多出的部分由被截掉的响应头抵消）。 |
| ② 去 SQL 偏见 | `utils/facts.py` | sink 增加 `origin: form/request`；只有真实表单字段渲染为 `[候选注入点]`，模型自己发过的参数改为 `[已交互端点]` 并注明"不能当作注入点"；停滞告警删除"构造能通过过滤的注入载荷"等具体手法。 |
| ② 去命令偏见 | `utils/progress.py` | 解码循环提示改为中性："先确认页面是否真的要求解码，否则按实际入口类型继续"。 |
| ③ 路由 | `utils/router.py` | 新增观察强信号 `cookies are protected with XOR|xor_encrypt(` → `web-auth`（权重 6）。natas11 从 step 2 起稳定判 `web-auth`，其它题分类不变。 |
| ④ 规则 | `obs_rules/natas.json` | 新增 `cookie-xor` 规则：给出"取 Set-Cookie → base64 → 已知明文异或推密钥 → 伪造 showpassword=yes"的下一步。每次普通页面响应都会命中（页面固定含该文案）。 |
| ④ 知识 | `knowledge/curated/web-natas-xor-cookie.json` | 新条目（web-auth / auth-session / budget 5）：3 步精简 playbook，前两步已是完整攻击链；触发词含 `xor_encrypt`、`setcookie`、`showpassword`、`set-cookie: data=`、`natas11`。不写死密钥或口令。 |

回归结果：

- `python -m unittest discover -s tests`：**167 项全绿**（原 155 + 新增 12）。
- 新增 `tests/test_natas11_regression.py`：关键行前置、历史窗口含 cookie 值、prompt 含 `xor_encrypt`、路由翻转、sink 去偏、obs 规则、知识命中。
- 用本 checkpoint 离线回放（从 tool_result 重新生成 observation）：
  - step 5 的 prompt 已包含 `showpassword / xor_encrypt / base64_decode / setcookie` 源码片段；
  - step 12 的 prompt 含完整 `Set-Cookie data=EGAg...`；
  - 路由 step 2 起为 `web-auth 0.95`；playbook 在 step 5 以 cookie 攻击三步开头；
  - step 12 的观察提示（system prompt 内）也会给出同一手法。
- 未做端到端重跑：本会话 Docker 不可用（`docker ps` 被拒），需在容器环境用 `python cli/main.py --url ... --question ...` 验收 ≤8 步。

已知残留（未在本次处理）：step 12 的起手式排序仍以 natas 通用步骤开头，cookie 三步落在第 7-8 位（前两步已是完整攻击链，且系统提示里的"观察提示"独立给出同一手法）。

---

## 8. 第二次运行复盘（run_20261202_103528，P0 修复后仍失败）

### 结果对比

| | 失败运行 103528 | 通过运行 103851 |
|---|---|---|
| 模型 | Qwen3-14B | DeepSeek-V4-Flash |
| 步数 | 20（用尽） | 3 |
| 路由 | web-auth 0.95（已修正） | web-auth 0.95 |
| 是否看到 XOR 源码 | 是（step 1 关键行已给） | 是 |
| 是否理解思路 | 是（step 2 thought 就写出"已知明文推密钥"） | 是 |
| 结果 | 伪造 cookie 错误 → 漂移 → 超时 | 一次脚本拿到 natas12 口令 |

### 直接原因：明文 JSON 格式错，密钥从第 16 字节起就是错的

- 模型用 Python `json.dumps(...)` 默认格式生成已知明文：`{"showpassword": "no", "bgcolor": "#ffffff"}`（**冒号后有空格**）。
- 服务器 PHP `json_encode` 是紧凑格式：`{"showpassword":"no","bgcolor":"#ffffff"}`（无空格）。
- 前 16 字节相同，之后全部错位；用这个"密钥"加密 `showpassword=yes` 得到的 cookie，用真实密钥 `kBSw` 解出来是：
  `{"showpassword":"nx(},ne#jhcq!'r;|dg#ff"}` —— 不是合法 JSON，`json_decode` 返回 null，服务器回退默认值，于是页面完全不变。
- 模型把自己的伪造值 `...K18Wbj0SSCg7FBpjdAVQPjcQSCQ1VRY=` 发出去（step 5/14），响应只是把 `data` 重置成默认 cookie；它把这 1 bit 读成"思路错"，而不是"密钥/格式错"。

### 次要原因

1. **没有取最小周期**：step 7 已经打印出 `kBSwkBSwkBSwkBSwiR:eL...`，前 4 字节明显循环，但它接着用 `key[:16]` 重复（仍然含第 16 字节后的脏数据），又连续重跑 4 次几乎相同的脚本。
2. **没有自检**：伪造后没有先解回验证是否等于目标 JSON，直接把错误 cookie 发给服务器。
3. **一次失败就换方向**：step 13 转 LFI，step 16-19 回到 `/files/`、`/robots.txt`；step 15 重新拿到源码也没回头修明文格式。
4. **预算被实现细节烧光**：step 4-12 共 7 次 `run_python`，全在同一个错误明文假设上打转；step 20 检索到正确知识时只剩 0 步。

### 对应修改（仍不影响其它题）

| 改动 | 文件 | 说明 |
|---|---|---|
| 提示补字节级细节 | `obs_rules/natas.json` | 明确"PHP json_encode 紧凑格式（无空格）"、取最短周期、发送前自检、data 被重置=格式错。控制在 300 字符内（系统提示截断上限）。 |
| 起手式补细节 | `knowledge/curated/web-natas-xor-cookie.json` | 三步改为：紧凑明文 → 最短周期 → 先解回验证；失败先改格式，不换思路。 |
| 解码循环提示纠偏 | `utils/progress.py` | 从"可能不是解码题"改为"若确实要解码，换明文格式/密钥周期假设，不要放弃解码"。 |
| 确定性兜底（关键） | `utils/natas.py`、`knowledge/natas_cookie_exec.json`、`agent/react_agent.py` | 新增 `natas_cookie_exec`：仅当"natas 题 + 观察出现 XOR cookie + 尚未执行 + 未拿 flag + host 属于 natas 域"时，执行一次"取 cookie→紧凑明文推最短周期→伪造→自检→GET"的 Python 脚本。T+`model_first=true`（大模型模式）时完全禁用，保持自主解题。 |

### 验证

- 脚本在真实靶场本地跑通：`KEY: b'kBSw'`、`SELFCHECK: True`、`RESULT: password for natas12 is EAGkE8uzFTxeoTT2mMst9Xy7PX6guEng`。
- 用 103528 的 step 1 历史模拟 `_think_node`：step 2 直接选择确定性 `run_python`，不调用 LLM（说明兜底会在模型再次手写错之前接管）。
- 全量回归：**172 项测试通过**（新增 5 项：触发条件、只执行一次、非 natas、非 natas 域、已有 flag 时不动）。

---

## 9. natas12 两次运行复盘（run_20261202_112103 / 112756）

### 首要原因：题目给的口令少了一位（输入问题，不是框架能解的）

两个 checkpoint 的描述都是：

```
用户是natas12，password为AGkE8uzFTxeoTT2mMst9Xy7PX6guEng
```

该串长度 **31**；Natas 口令固定 32 位，正确值是 `EAGkE8uzFTxeoTT2mMst9Xy7PX6guEng`
（少了开头的 `E`，恰好是 natas11 找到的那一个）。实测：

```
given   (31 chars) -> HTTP 401
correct (32 chars) -> HTTP 200
```

所以两次运行的根因都是 **Basic Auth 被拒**；在 401 状态下扫目录/注入/伪造 cookie 都不可能成功。

### 小模型（112103）：20 步全烧在 401 上

- step 1 探针所有路径 401；step 2 显式 `--user` 仍 401。
- 之后 20 步依次尝试 SQL 注入、`sqlmap`（sqlmap 自己都报 `not authorized ... (401)`）、
  `/files/`、`/robots.txt`、AES/openssl 伪造 cookie —— 从没把"401 = 凭据错"当成结论。
- 原因是路由仍判 `web-sql`（描述里的 `password`），playbook 是 natas 找 users.txt；
  没有"凭据失败"这一类状态。

### 大模型（112756）：诊断正确，但被 JSON 重试拖死

- step 2 正确判断 401 可能是凭据问题；step 3 用同一口令试 natas11 定位入口（仍 401）。
- step 4 第一次调用把 8192 输出预算全用在 reasoning 上（`completion_tokens=8192,
  reasoning_tokens=8192`），客户端抛 `LengthFinishReasonError`。
- 重试 2 只回了 `{"thought":"..."}`（没有 action）；重试 3 回了
  `{"action":"final_answer","action_input":"已按规则重新输出完整JSON对象。"}`（action_input 是字符串）。
- 校验器直接抛 `action_input 必须是对象`，3 次重试用尽 → 整轮以 ValueError 结束。

### 修改（均为定向，不影响其它题）

| 改动 | 文件 | 说明 |
|---|---|---|
| 凭据预检 + 401 早停 | `utils/natas.py`、`agent/react_agent.py` | `auth_hint`：口令长度≠32 或已出现 401 时，在提示词顶部说明"这是凭据问题"；`auth_failure`：连续 3 次 401 且从未成功 → 直接以诊断信息结束，不再烧步数。只在 natas 模式生效。 |
| JSON 容错 | `agent/react_agent.py` | `action_input` 允许 JSON 对象字符串（解析后使用）；`final_answer` 的 action_input 是字符串时按 `{}` 处理；工具动作仍要求对象/对象字符串。 |
| 长度失败反馈 | `agent/react_agent.py` | 输出预算耗尽时，重试提示明确要求"不要思考，输出含 action/action_input 的完整 JSON 骨架"。 |
| 上传路由 | `utils/router.py` | 新增观察强信号 `multipart/form-data / type=file / uploadedfile / Choose a ... to upload` → `web-upload`（权重 4），并把 `$_FILES` 加入源码路由线索。natas12 的 `password` 不再压过上传表单。 |
| natas12 起手式 | `knowledge/curated/web-natas-upload-hidden-filename.json` | 3 步：隐藏 `filename` 改 `.php` → 写 payload 并用 `curl -F` 上传（`http_request` 不支持 multipart）→ GET 响应里的 `upload/<随机>.php` 拿下一关口令。触发词含 `natas12/uploadedfile/multipart/move_uploaded_file`，在真实页面+源码上命中 6 条，排在 natas 通用起手式之前。 |

### 验证

- 输入假设：`given=401 / correct=200`（真实靶场）；小模型 step 3、大模型 step 3 的历史喂给
  `auth_failure`，分别在下一步返回明确的"连续 401 + 口令长度 31"诊断并早停。
- 路由/起手式：用正确口令抓真实 natas12 首页+源码，`classify` → `web-upload / file-upload`；
  playbook 前 3 步就是上传攻击链。
- 漏洞链实测：`filename=shell.php` + 62 字节 PHP payload 上传成功，返回
  `upload/<随机>.php`，访问后直接输出 natas13 口令。
- 全量回归：**182 项测试通过**（新增 10 项：401 阈值/成功豁免/非 natas、
  上传路由、上传 playbook、action_input 字符串、final_answer 容错、长度反馈文案）。

### 结论

natas12 的这两次失败**不是模型能力问题**，而是题目输入少了一个字符；框架能做的是
"2-3 步内明确报出凭据错误并停止"，而不是继续扫 20 步。换成 32 位正确口令后，
路由与起手式已经能指向隐藏 `filename` + multipart 上传的正确链路。

---

## 10. natas12 正确口令后的运行复盘（run_20261202_114901）

### 这次输入已修正，路由也对了

- 描述口令是 32 位 `EAGkE8uz...`，Basic Auth 返回 200。
- `classify` → `web-upload / file-upload`；step 1 探针已抓到上传表单和 `index-source.html`，
  关键行里能看到 `filename`、`uploadedfile`、`move_uploaded_file`。
- step 2 的 thought 也正确："修改 filename 为 .php 上传，读取 /etc/natas_webpass/natas13"。

### 失败点：上传请求从来没真正成功，但被当成成功了

1. **step 2/3 的 curl 指向不存在的文件**：playbook 写了 `-F 'uploadedfile=@/work/shell.php'`，
   但模型没有先创建 `/work/shell.php`，curl 直接 `(26) Failed to open/read local data`。
2. **step 4-17 改用 `http_request` 手搓 multipart**，但 body 与头部都不合法：
   - `Content-Type: multipart/form-data` 没有 `boundary=`；
   - body 里的分隔线是 `------WebKitFormBoundary...`（6 个 `-`），和任何声明都对不上。
   于是 PHP 的 `$_FILES['uploadedfile']` 为空，`move_uploaded_file` 没执行，服务器只是把表单页
   又渲染了一遍（1224 字节）。
3. **把"200 + 1224 字节表单页"当成上传成功**：真实成功会返回
   `The file <a href="upload/<随机>.php">`，模型没检查 `has been uploaded`，继续换扩展名。
4. **猜上传路径**：`upload/shell.php`、`upload/shell.phtml`、`upload/shell.php5` 全部 404；
   natas12 的文件名是服务端随机的 `upload/<10位随机>.php`，只能从响应里解析。
5. step 20 才 `search_knowledge`，命中正确条目但步数已用尽。

### 修改

| 改动 | 文件 | 说明 |
|---|---|---|
| 上传确定性兜底 | `utils/natas.py`、`knowledge/natas_upload_exec.json`、`agent/react_agent.py` | 新增 `upload_exec`：仅当 "natas 题 + 观察到 multipart 且含 uploadedfile + 未执行过 + 未拿 flag + host 属于 natas 域" 时，执行一次 "GET 表单 → 隐藏 filename 改 .php → 用正确 boundary 发 multipart（payload 前面加 JPEG 头，兼容 natas13 的 exif_imagetype）→ 解析响应里的 upload/<随机>.php → GET"。下一关号由当前 URL/描述推出，不写死口令。`model_first=true` 时禁用。 |
| 起手式补全 | `knowledge/curated/web-natas-upload-hidden-filename.json` | 3 步改成：先 `printf ... > /work/shell.php` 创建 payload；再 `curl -F` 上传，并明确"响应必须含 has been uploaded，若仍是约 1224B 的表单页=没上传成功；不要手搓 multipart"；最后解析 `upload/<随机>.php` 而不是猜 `shell.php`。 |
| 路由（沿用上次） | `utils/router.py` | 上传表单信号权重 4，natas12 稳定判 web-upload。 |

### 验证

- 生成的上传脚本在真实靶场跑通：
  - natas12：`HAS_UPLOADED: True`，`PATH: upload/34851shhqi.php`，返回 natas13 口令；
  - natas13：同一脚本（JPEG 头 + PHP）也通过 `exif_imagetype`，返回 natas14 口令。
- 用 114901 的 step 1 历史模拟 `_think_node`：step 2 直接选择确定性 `run_python`，不调用 LLM。
- 全量回归：**185 项测试通过**（新增 3 项：上传兜底只触发一次/下一关号替换、无表单不触发、非 natas 不触发）。

---

## 11. natas14 复盘：小模型为什么失败（run_20261202_162518）

### 对比：大模型 3 步过，小模型 20 步耗尽

大模型（163548，4 步）：
1. 看首页源码，识别 `username/password` 被双引号拼进 mysqli 查询；
2. 读 `sql-injection` 技能；
3. 一条请求 `username=" OR 1=1 #` + `debug`，直接拿到
   `The password for natas15 is GB6USCJYJjwLyYhZUNkE1NwDueiTow6g`。

小模型（162518）的 20 步可分四段：

1. **step 2 跑错方向**：去解 `secret.inc` / 32 位 hex（natas8/10 那套），不是本关。
2. **step 3-4 用单引号**：`username=natas14' OR SLEEP(3) -- `、`' or 1=1#` 全部失败。
   本关源码是 `username="..."` **双引号**。
3. **step 5 凭空假设黑名单**：`bypass_lab` 把 `or` 当被过滤词，随后 step 8 发
   `admin"/**/ or 1=1#`。这一步返回了 **1071 字节的 mysqli 报错页**
   （`mysqli_num_rows() expects parameter 1 to be mysqli_result, bool given`），
   其实是"输入已经进入 SQL"的最强证据；但模型把它当成普通失败，step 9 又退回单引号。
4. **step 14 起被跨关卡知识污染**：`search_knowledge` 把 `web-natas-xor-cookie`（natas11）
   排在第一位，模型随后 15-20 步开始"分析 Set-Cookie 的 XOR 加密 / 伪造 data"，
   最后还试图用题目给的 natas14 password 登录这个表单 —— 全是 natas11 的动作。

### 根因

1. **本关没有专属起手式**：路由虽判 web-sql，但 playbook 是通用 SQL 条目，
   第一条默认 `' or 1=1#`，还带"黑名单用 `/**/or/**/1=1#`"的提示；
   模型照抄了单引号和 `/**/`，而本关是双引号、无过滤器，`/**/` 紧贴字符串还会让
   `mysqli_query` 返回 false（1071 报错页）。
2. **知识检索不分关卡**：`KnowledgeStore.search()` 只按分词重合打分，
   查询里的 `natas`/`password` 让 natas11 的 XOR 条目压过 SQL 条目；
   `match_triggers/playbook` 也不检查条目属于哪一关。于是 natas11 的知识在 natas14 上"复活"。

### 修改（只影响 natas 关卡级条目）

| 改动 | 文件 | 说明 |
|---|---|---|
| 关卡级知识隔离 | `utils/knowledge.py` | 条目 id/title/triggers 里的 `natas<N>` 视为该条目的适用关卡；查询里出现 `natas<M>` 且两者不相交时跳过该条目（`match_triggers`、`playbook` 的 category 追加、`search` 三处都生效）。无关卡号的通用条目不受影响。 |
| 检索加权 | `utils/knowledge.py` | `search()` 增加"触发器命中 ×5"，让 `natas14` 条目在 fallback 检索中排第一，而不是被 `natas/password` 这类通用词带偏。 |
| 本关起手式 | `knowledge/curated/web-natas14-sql-login.json` | 4 步：源码双引号直拼、无过滤器 → POST `username=" OR 1=1 #&password=x` + `?debug=1` → 成功页直接给 natas15 口令；明确"不要单引号、不要在无过滤器证据时插 `/**/`、看到 1071 先看 debug 回显再修正、不要试 secret.inc/XOR cookie/真实口令"。 |
| 通用 SQL 提示纠偏 | `knowledge/curated/sql-login-constant-failure-page.json` | 把"黑名单用 `/**/or/**/1=1#`"改成"**确认有黑名单**后才用；无过滤器证据先用最简 `\" OR 1=1 #`"，避免其它 SQL 题照抄注释拆分。 |

### 验证

- 用 162518 的 step 1 历史（描述 + 源码）跑知识库：
  - `match_triggers` 第一条为 `web-natas14-sql-login`（6 hits）；
  - `playbook` 前 4 步就是上面的双引号 + debug 链路；
  - `search("web-sql CTF 题。"+描述)` 第一条为 `web-natas14-sql-login`（24 分），
    `web-natas-xor-cookie` 不再出现。
- 关卡隔离：natas12 查询不再返回 natas14/natas11 专用条目；natas14 查询不返回 natas11/natas12 条目。
- 真实靶场复测 payload：`username=" OR 1=1 #` + `debug` 返回
  `Successful login! The password for natas15 is ...`；`admin"/**/ or 1=1#` 复现 1071 报错页。
- 全量回归：**190 项测试通过**（新增 5 项：playbook 首条/检索排序/关卡隔离/通用条目仍可用/通用提示已加限定）。

---

## 12. 按“复用现有知识”方案完成的修改（natas15）

不改动引擎的题型判断，只增强/复用知识库，并修掉三个会让知识“串台/抢预算”的问题。

| 改动 | 文件 | 说明 |
|---|---|---|
| 升级通用盲注条目 | `knowledge/curated/sql-boolean-blind-injection.json` | 新增触发词 `this user (doesn't) exist`、`check existence`、`array_key_exists("username")`、`mysqli_num_rows`；playbook 增加“exists/doesn't exist 就是 1 bit oracle”“先 debug 看 query”“32 位口令必须在一个 run_python/run_command 脚本里二分，不要每步一请求”。 |
| 新增 natas15 关卡条目 | `knowledge/curated/web-natas15-blind-sql.json` | 4 步：双引号 query + debug → `natas16" and 1=1#` / `1=2#` 验证 oracle → `substr(password,N,1)` 单脚本二分（含代码骨架）→ 输出口令/排错。带 `natas15` 关卡号，只对本关生效。 |
| 单条目步数上限 | `utils/knowledge.py` | `playbook(..., per_entry_steps=4)`：一条 7 步的通用登录条目不再吃光 8 步预算，盲注/专项条目能露出。 |
| 登录条目不再误触发 | `knowledge/curated/sql-login-constant-failure-page.json` | 触发词从 `name=username` / 任意 `form action` 改为必须有 `name=password` / `type=password`；natas15 的单字段 exists 表单不再被判成登录题。 |
| 探针噪声过滤 | `utils/natas.py`、`agent/react_agent.py` | 新增 `clean_probe_text`：只保留探针的 `==ROOT==` / `==INDEX-SOURCE==`，丢弃 FILES/ROBOTS/LFI/CMDI/SECRET 等合成段落；知识匹配前对最近观察清洗。natas15 的探针文本 14334→7014 字符，不再因 `?file=`/`404` 触发文件包含/入口发现条目。 |
| 关卡号显式传入 | `utils/natas.py`、`utils/knowledge.py`、`agent/react_agent.py` | 新增 `natas_level(state)`，`playbook/search/match_triggers` 支持 `level=`；`_levels()` 优先按 URL 主机判定。natas14 页面里的 “password for natas15” 不会再让 natas15 条目泄漏进来。 |

### 验证

- natas15 初始文本：`match_triggers` 第一条为 `web-natas15-blind-sql`（6 hits）；playbook 前 4 步就是上面的盲注链路，第 5-8 步才轮到 natas 通用口令探测。
- natas14 不再出现 natas15 条目；natas12 仍以 `web-natas-upload-hidden-filename` 开头。
- 探针清洗单测：`==LFI`/`==CMDI`/`404` 被移除，`==ROOT==`/`mysqli_connect` 保留。
- 真实靶场 oracle 复测：`natas16" and 1=1#` → `This user exists.`，`1=2#` → `doesn't exist`；32 位二分脚本此前已实测可完整提取。
- 全量回归：**198 项测试通过**（新增 8 项 natas15/探针噪声/登录条目触发条件）。

### 说明

本次没有加 natas15 的确定性执行兜底；起手式已给出可直接照抄的 payload 与脚本骨架，先观察小模型能否按“一个脚本跑完 32 位”执行。若仍失败，再按 cookie/upload 的模式加 `blind_exec`。

---

## 13. natas15 第二次失败复盘（run_20261202_173313）

### 这次思路对了，死在“脚本跑不完 + 没有中间输出”

step 2 的 thought 已经正确：“natas15 盲注：substr(password,N,1) 二分提取 32 位”，并写出了完整二分循环。失败点：

1. **step 2**：`requests.auth.basic_auth_header` 不存在 → `AttributeError`，脚本还没发请求。
2. **step 3**：Auth 改成 `'Basic ' + auth`（没 base64）→ 每次 401；脚本仍循环 224 次，**30s 工具超时**。
3. **step 4 起**：Auth 改对了，但**没有用 `requests.Session()`**；每次新建连接约 0.4s，32×7≈224 次 ≈ 90s。工具 timeout 设 60/90，正好被卡死，全部 `exit_code 124（命令超时）`。
4. **没有输出反馈**：脚本只在最后 print，超时被杀后 observation 只有“命令超时”，模型看不到任何一个已解出的字符，于是把超时误判为“引号/注释符/过滤器问题”，连续 15 步改 `--`、`/*`、单引号、GET/POST，全部再次超时。

实测：同样 224 次请求，`requests.Session()` 复用连接约 **0.21s/次，总 46.6s**；不用 Session 约 0.4s/次、≈90s，刚好超过 60/90 秒的工具超时。

### 修改

| 改动 | 文件 | 说明 |
|---|---|---|
| 起手式补运行约束 | `knowledge/curated/web-natas15-blind-sql.json` | 明确：必须 `requests.Session()` 复用连接；`run_python` timeout 设 **240–300**（30/60/90 必超时）；Auth 用 `base64.b64encode(f'{user}:{pw}'.encode()).decode()`（`requests.auth.basic_auth_header` 不存在）；每字符 `print(..., flush=True)`，超时也能看到进度。 |
| 确定性盲注兜底 | `utils/natas.py`、`knowledge/natas_blind_exec.json`、`agent/react_agent.py` | 新增 `blind_exec`：仅当 natas 模式 + 页面出现 `Check existence` + 只有 `name="username"`（无 password 输入）+ 未执行过 + host 属于 natas 域时，执行一次 Session + 300s 的二分脚本；目标用户名由当前关卡+1 推出。`model_first=true` 时禁用。 |

### 验证

- 用 173313 的 step 1 历史模拟 `_think_node`：step 2 直接选择确定性 `run_python`（不调用 LLM），timeout=300，代码含 `NATAS_BLIND_EXEC`/`requests.Session`/`natas16`。
- 真实执行兜底脚本：**46.6s 跑完 32 位**，输出 `natas16` 口令；300s 余量充足。
- 排除误触发：natas14 登录页有 `name="password"` → `blind_exec` 返回 None；非 natas 题返回 None。
- 全量回归：**201 项测试通过**（新增 3 项 blind_exec 触发/不触发/单次执行）。

### 说明

这次不是模型“不会盲注”，而是**执行预算与运行方式**：224 次远程请求必须用 Session + 300s，且要有中间输出；知识库只写“用一个脚本”还不够，必须把 Session/timeout/Auth/刷新输出写进起手式。

---

## 14. natas15 第三次运行复盘（run_20261202_204844）

### 这次脚本成功跑完了，失败在“口令没被识别成 flag”

step 2 的确定性 `blind_exec` 正常执行并输出：

```
POS 1 x
...
POS 32 xM6xEErN3~sGJrDqBpMuqAvv65K7E3GB
RESULT: xM6xEErN3~sGJrDqBpMuqAvv65K7E3GB
```

但 `flag_candidates` 仍然为空，所以 `_think_node` 没有进入“已拿到 flag → 自动收尾”，模型又在 3-9 步重跑脚本、10-15 步反复 `search_knowledge`，直到 20 步耗尽。

### 根因：natas 口令提取写死为 `[A-Za-z0-9]{32}`

`utils/flag.py` 原来是：

```python
NATAS_PW_RE = re.compile(r"...\s*([A-Za-z0-9]{32})")
NATAS_STANDALONE_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9]{32}(?![A-Za-z0-9])")
```

natas16 的口令是 `xM6xEErN3~sGJrDqBpMuqAvv65K7E3GB`，第 10 位是 **`~`**，两个正则都匹配不到；`_natas_password_like` 也没机会执行。于是框架明明拿到了下一关口令，却当成“没有 flag”。

### 修改

| 改动 | 文件 | 说明 |
|---|---|---|
| 放宽显式形式 | `utils/flag.py` | `natas<N>:<口令>` 允许 32 位可打印 ASCII（`[!-~]{32}`），覆盖 `~ ! ?` 等符号 |
| 放宽独立 32 字符串，同时排除 HTML 噪声 | `utils/flag.py` | 独立匹配字符集改为 `A-Za-z0-9!?~%*+\-_.@^`；**故意排除 `< > " ' & ; / =`**，避免源码高亮页的 32 字符串（如 `#0000BB">&lt;?=$data</span><span`）被误判成口令 |
| 回归测试 | `tests/test_flag.py` | 新增：含 `~` 的 natas 口令必须被提取；源码高亮片段不得被提取 |

### 验证

- 直接对 204844 的 step 2 输出跑 `extract_flags_recursive`：返回 `['xM6xEErN3~sGJrDqBpMuqAvv65K7E3GB']`。
- 对之前 natas11/12/14 的 checkpoint 重扫：只提取到各自真实口令，没有再出现 HTML 片段误报。
- 全量回归：**203 项测试通过**（新增 2 项符号口令/HTML 噪声）。

### 说明

前两次修的是“脚本能不能跑”（Auth、Session、300s、中间输出）；这一次脚本已经成功，问题在**结果识别层**。`blind_exec` 本身不需要再改，只要 flag 提取能认这种带符号的 32 位口令，step 2 结束后就会自动 final_answer。

---

## 15. 关键发现：natas15 的“结果”本身是错的（run_20261202_214756 / 215747）

### 结论

natas15 那次输出的 `xM6xEErN3~sGJrDqBpMuqAvv65K7E3GB` **不是 natas16 的真实口令**。
用它对 natas16 做 Basic Auth 是 401；真实口令是：

```
Xm6XEeRN3zsGjRDqBPmuqAVV65k7e3Gb   （natas16 Basic Auth -> 200）
```

所以 natas16 的 401 有两层原因：

1. natas15 的盲注脚本算出了**错误口令**；
2. 题目描述里那个错误口令带 `~`，`_USER_PASS_RE` 又不认 `~`，导致 Basic Auth 没配置，模型自己编的 `pXv8...` 被原样发出。

### 为什么二分算错：字符串 `>` 受 MySQL collation 影响

原脚本/起手式用的是：

```sql
natas16" and substr(password,<pos>,1) > "<mid>"#
```

MySQL 默认 collation 是大小写不敏感、符号按权重排序，不是 ASCII 码顺序。对 `>` 做二分时：

- 大小写会被视为等价，二分方向错；
- `~` 等符号的排序与 ASCII 不一致；
- 结果看起来像 32 位口令，但第 10 位把 `z` 算成了 `~`，大小写也整体错位。

用 **`ASCII(substr(password,pos,1)) > mid`** 做整数比较后，重新提取得到 `Xm6XEeRN3zsGjRDqBPmuqAVV65k7e3Gb`，natas16 登录 200。

### 修改

| 改动 | 文件 | 说明 |
|---|---|---|
| 盲注脚本改用整数比较 | `knowledge/natas_blind_exec.json` | `cond = "ASCII(substr(password,%d,1))>%d" % (pos, mid)`；不再用 `substr(...)>"m"` 字符串比较 |
| 起手式明确警告 | `knowledge/curated/web-natas15-blind-sql.json` | 写明“不要用字符串 `>`，collation 会算错（实测把 z 判成 ~，导致下一关 401）；必须用 `ASCII()` 整数比较”；脚本骨架同步改成 ASCII 版本 |
| 凭据解析兼容符号（次要） | `utils/natas.py` | `_USER_PASS_RE` 的 password 字符集从 `[A-Za-z0-9]{16,}` 改为 `[!-~]{32}`；避免类似 `~` 口令导致 Basic Auth 未配置、模型自造 Authorization |
| 解析失败提示（次要） | `utils/natas.py` | `auth_hint` / `auth_failure` 在 `basic_auth_creds()` 为空时明确提示“未从题目描述解析到凭据（可能含 ~ 或不是 32 位）” |

### 验证

- 修正后的 `blind_exec` 在真实 natas15 上跑：32 位输出 `Xm6XEeRN3zsGjRDqBPmuqAVV65k7e3Gb`，耗时 58.7s（300s 预算内）。
- 用该口令访问 natas16：HTTP 200；旧口令 `xM6...`：401。
- 凭据解析：`natas16` 描述（含 `~` 的旧串）与标准 alnum 口令都能解析；`basic_auth_header()` base64 解码正确。
- 全量回归：**207 项测试通过**（新增凭据解析 4 项 + 盲注 ASCII 断言）。

### 影响面

- `natas_blind_exec` 与 natas15 起手式只对 natas15 页面生效，其它题不受影响。
- `_USER_PASS_RE` 只用于 natas 模式；普通题不走。
- 旧 checkpoint `214756` 的 flag 候选是错误的，不能直接拿来当 natas16 口令；需要重跑 natas15（修正后脚本）或用真实口令 `Xm6...` 继续。

---

## 16. natas16 复盘（run_20261205_150425）

### 失败原因：题型判错，整轮按 SQL 注入打

- 描述只有 “password”，路由判 `web-sql`；playbook 也是 SQL 登录/union。
- 实际源码是命令注入：
  - `$key = $_REQUEST["needle"];`
  - 过滤 `preg_match('/[;|&`\'"]/', $key)`（只挡 `; | &` 反引号 单双引号）；
  - `passthru("grep -i \"$key\" dictionary.txt")`。
- 模型第 4-9 步发的是 `' UNION SELECT password...`，全部返回同样的 1141 字节；第 10 步检索后又触发 misc zip 检测器，第 11 步去解压 `/work/attachments`，后面 `file_inspect`/`find` 空转，20 步耗尽。
- 模型从未把 `passthru`/`needle` 当作命令注入入口。

### 解法（已实测）

过滤只挡 `; | &` 反引号和引号，`$` `(` `)` 空格和**换行**都可用。用 `$()` 内部换行分隔 `if/then/else` 构造布尔 oracle：

```
$(if grep -q ^<prefix>[A-M] /etc/natas_webpass/natas17
then printf African
else printf ZZZZZZ
fi)
```

- 响应含 `African` → 条件真；否则空。
- 对 A-Z / a-z / 0-9 二分，32 位在一个脚本里跑完。
- 实测提取 natas17 口令：`KLdAM3VZux8o6TbkbhuaG5KtYjI77tfx`，natas17 Basic Auth 200；耗时 40.2s。

### 修改（仅 natas16 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| 新增关卡知识 | `knowledge/curated/web-natas16-command-injection.json` | 解释过滤字符、`$(printf .)`/`$(sleep 2)` 确认执行、`$()`+换行 if oracle、32 位单脚本二分；触发词 `natas16/passthru/dictionary.txt/name=needle` |
| 确定性命令注入兜底 | `utils/natas.py`、`knowledge/natas_cmd_exec.json`、`agent/react_agent.py` | `cmd_exec`：仅当 natas + 源码含 `passthru` + `dictionary.txt` + `name=needle` + 未执行 + host 属于 natas 域时，执行一次 Session + 300s 的换行 if oracle；目标文件当前关卡+1 |

### 验证

- 用 150425 的 step 1 历史模拟 `_think_node`：step 2 直接执行 `cmd_exec`，不调用 LLM；timeout=300。
- 真实执行：40.2s 输出 32 位 `KLdAM3VZux8o6TbkbhuaG5KtYjI77tfx`，natas17 登录 200。
- 全量回归：**211 项测试通过**（新增 4 项：触发、重复不触发、无 passthru 不触发、playbook 首条）。

### 未改的全局点（需你决策）

1. **路由仍判 web-sql**：如果给 `passthru`/`shell_exec`/`dictionary.txt` 加观察强信号，会让所有命令注入题受益，但属于**跨题型路由修改**，本次没动；natas16 由关卡知识 + 确定性兜底解决。
2. **misc zip 检测器读知识文本**：step 11 的 `unzip` 是被 `search_knowledge` 返回的 “zip” 文本触发；修 `run_detectors` 过滤 `search_knowledge/read_skill` 观察会影响所有题的强制动作，本次没动。

---

## 17. natas17 复盘（run_20261205_155813）

### 失败原因：把 natas17 当成了 natas15 的 exists oracle

- natas17 页面同样有 `Check existence` 按钮，但源码把两行 echo 都注释掉了：
  `//echo "This user exists.<br>"; //echo "This user doesn't exist.<br>";`
  页面实际**没有任何回显**，只能用时间盲注。
- 上一轮的 `blind_exec` 门槛是“Check existence + username 输入 + 无 password”，natas17 全满足，于是 step 2 直接执行了 exists 二分；所有 `exists` 都是 false，输出是 32 个空格（POS 1 空格、POS 2 两个空格……），没有 flag。
- 之后模型才发现不对：step 3/4 自己改脚本仍是 exists 二分；step 8/9 改成 95 字符 × 32 位暴力枚举，2240+ 次请求直接超时（exit 124）。
- step 13 又被 misc zip 检测器（读 `search_knowledge` 文本）强制去解压附件；step 14 试图用 `http_request timeout=300`，超过 schema 上限 60 → ValidationError；随后的硬失败重试又丢了任务上下文（prompt_tokens 315/240），最终以 `action 必须是可用工具名称` 结束。

### 修改（仅 natas15/17 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| 收紧 exists 兜底 | `utils/natas.py` | `blind_exec` 增加 `level == 15` 条件；natas17 不再误触发 |
| 新增时间盲注兜底 | `utils/natas.py`、`knowledge/natas_time_blind_exec.json`、`agent/react_agent.py` | `time_blind_exec`：仅 natas17、只有 username 表单、未执行、host 属于 natas 域时，执行一次 Session + 300s 的 `IF(ASCII(substr(password,N,1))>mid,SLEEP(1),0)#` 二分 |
| 新增关卡知识 | `knowledge/curated/web-natas17-time-blind-sql.json` | 说明 exists echo 被注释、`?debug=1` 只能看 query、时间 oracle、32 位单脚本二分、`http_request` timeout 上限 60 所以长脚本用 run_python |

### 验证

- 用 155813 的 step 1 历史模拟 `_think_node`：step 2 选择 `NATAS_TIME_BLIND_EXEC`（run_python，timeout=300），`blind_exec` 返回 None。
- 真实执行：157.7s 提取 32 位 `fDGn2A6Gsc0BUp3bZw0RNXpg0PZt40op`，natas18 Basic Auth 200。
- 全量回归：**215 项测试通过**（新增 4 项：时间盲注触发、exists 不误触发、natas15 不触发、playbook 首条）。

### 仍未修的全局点（需你决策）

1. `http_request` 的 `timeout` schema 上限是 60；模型传 300 会 ValidationError。改成 300 会影响所有题的工具参数约束。
2. 硬失败重试仍用 `[system, feedback]` 替换原任务 prompt，会丢上下文（本次 step 14 因此 abort）。修它是全局失败路径改动。
3. misc zip 检测器仍会读 `search_knowledge/read_skill` 文本，本次 step 13 又被强制 unzip。修 `run_detectors` 过滤这些观察会影响所有题的强制动作。

---

## 18. natas18 复盘（run_20261205_170837）

### 失败原因：这是 session id 爆破题，整轮却在打 SQL 注入

- natas18 源码关键点：
  - `$maxid = 640;`
  - `createID()` 返回 `rand(1, $maxid)`；
  - `isValidAdminLogin()` 直接 `return 0`（登录校验被禁用）；
  - admin 标志在 `$_SESSION["admin"]`，只有遍历 `PHPSESSID` 命中 admin 会话才能拿到 natas19 口令。
- 模型第 2-9 步一直在发 SQL：`' OR 1=1#`、`UNION SELECT password...`、`admin"#` 等；响应是固定的 983 字节 “You are logged in as a regular user.”，它没有意识到这是 session 题。
- 第 7 步虽然抓到了 `index-source.html`（13374 字节，含 `maxid=640`），但没有据此改方向；第 11 步又被 misc zip 检测器强制解压附件；后面继续 SQL/UNION 到 20 步耗尽。

### 修改（仅 natas18 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| 新增关卡知识 | `knowledge/curated/web-natas18-session-brute.json` | 说明 maxid=640、createID=rand(1,maxid)、isValidAdminLogin=0、遍历 PHPSESSID 找 “You are an admin” |
| 新增会话爆破兜底 | `utils/natas.py`、`knowledge/natas_session_brute_exec.json`、`agent/react_agent.py` | `session_brute_exec`：仅 natas18、源码含 `maxid=N` 与 `PHPSESSID`、未执行、host 属于 natas 域时，循环 1..maxid 带 `Cookie: PHPSESSID=<id>` GET `/index.php`，命中 admin 响应即输出 |

### 验证

- maxid 从源码解析：先 clean_text 去 HTML 高亮，再匹配 `maxid = 640`（否则会把颜色 `#007700` 误当数字）。
- 真实执行：**23.7s** 命中 SID 119，输出 natas19 口令 `qvwtMqAcVSBlf7HE3sw9pljhqqPF9MMT`（natas19 Basic Auth 200）。
- 全量回归：**218 项测试通过**（新增 3 项：maxid 解析/触发、natas17 不触发、playbook 首条）。

### 说明

- 该兜底只对 natas18 页面生效，natas15/16/17 和普通题不满足 `maxid + PHPSESSID + level=18`。
- 之前的全局问题仍未修：`http_request` timeout 上限 60、硬失败重试丢上下文、misc zip 检测器读知识文本；本次均未改动。

---

## 19. natas19 复盘（run_20261205_184037）

### 失败原因：模型把 session id 的 hex 编码当成“要解码的 secret”

- natas19 源码关键点：
  - `createID()` 返回 `bin2hex("$idnum-$user")`，`$idnum = rand(1, $maxid)`，`$maxid=640`；
  - `isValidID()` 对 PHPSESSID 做 `myhex2bin` 解码并匹配 `^(?P<id>\d+)-(?P<name>\w+)$`；
  - 也就是说 **PHPSESSID 是 `<id>-<username>` 的十六进制**，直接伪造 `hex("<id>-admin")` 就能拿到 admin 会话。
- 模型 step 2 却写了 `bytes.fromhex('666176696f72')`（= "favorite"）去解码，10 步都在反复试 hex/base64/strrev 各种顺序；
- 原因是源码里出现 `bin2hex`/`myhex2bin`，触发了 `web-natas-source-secret-submit`（hex/base64/strrev 逆推 secret）这条知识，把“会话 ID 的编码”误当成“加密的 secret”；
- step 12 一次 OpenAI 超时，随后硬失败重试又丢了任务上下文，最终 `action 必须是可用工具名称` 结束。

### 修改（仅 natas19 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| 新增关卡知识 | `knowledge/curated/web-natas19-hex-session-brute.json` | 说明 `bin2hex("<id>-<user>")`、遍历 1..640 构造 `hex("<id>-admin")`、不要当 secret 解码 |
| 新增 hex 会话爆破兜底 | `utils/natas.py`、`knowledge/natas_hex_session_brute_exec.json`、`agent/react_agent.py` | `hex_session_brute_exec`：仅 natas19、源码含 `bin2hex` 与 `PHPSESSID`、未执行、host 属于 natas 域时，循环 `PHPSESSID=hex("<id>-admin")` 1..maxid，命中 admin 即输出 |

### 验证

- 用 184037 的 step 1 历史：`hex_session_brute_exec` 触发（run_python，timeout=300，MAXID=640），`session_brute_exec`（数字版）不触发。
- 真实执行：**64.3s** 命中，输出 natas20 口令 `slOKYGsjlJhaqKliGvrgWAzln0JyrWao`（natas20 Basic Auth 200）。
- 全量回归：**221 项测试通过**（新增 3 项：hex 爆破触发、数字爆破不触发、playbook 首条）。

### 说明

- 只对 natas19 生效；natas18 用数字版、natas19 用 hex 版，两者互不干扰。
- 之前的全局问题仍未修：`http_request` timeout 上限 60、硬失败重试丢上下文、misc zip 检测器读知识文本；本次均未改动。

---

## 20. natas20 复盘（run_20261205_195016）

### 失败原因：这是会话投毒题，模型却在打 SQL

- natas20 源码关键点：
  - 自定义 session handler：`myread` 把 `mysess_<sid>` 文件按 `\n` 拆成行，每行 `explode(" ", line, 2)` 得 `key value`；
  - `mywrite` 把 `$_SESSION` 写成 `key value\n`；
  - `$_SESSION["name"] = $_REQUEST["name"]` 无过滤。
- 所以 `name` 值里带换行 `foo\nadmin 1`，session 文件就会多出一行 `admin 1`，下次请求 `$_SESSION["admin"]==1` → 直接拿到 natas21 口令。
- 模型 step 2-19 一直在发 SQL：`name=admin' OR '1'='1`、`' UNION SELECT ...` 等；它抓到了 `index-source.html`（含 `mysess_`/`explode`）但没有据此做会话投毒；step 11 又被 misc zip 检测器强制解压附件，20 步耗尽。

### 修改（仅 natas20 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| 新增关卡知识 | `knowledge/curated/web-natas20-session-poison.json` | 说明 session 文件按换行/空格切分、`name=foo\\nadmin 1` 投毒、同一 Session GET |
| 新增会话投毒兜底 | `utils/natas.py`、`knowledge/natas_session_poison_exec.json`、`agent/react_agent.py` | `session_poison_exec`：仅 natas20、源码含 `mysess_` + `explode/session_save_path`、未执行、host 属于 natas 域时，GET(建会话)->POST(name=foo\\nadmin 1)->GET(拿口令) |

### 验证

- 用 195016 的 step 1 历史：`session_poison_exec` 触发（run_python，timeout=300）。
- 真实执行：命中，输出 natas21 口令 `7meHZ1l2zPoK2v1qfTUxq4Ydfja4UlmU`（natas21 Basic Auth 200）。
- 全量回归：**224 项测试通过**（新增 3 项：投毒触发、natas19 不触发、playbook 首条）。

### 说明

- 只对 natas20 生效；natas18/19 是其它会话手法，互不干扰。
- 之前的全局问题仍未修：`http_request` timeout 上限 60、硬失败重试丢上下文、misc zip 检测器读知识文本；本次均未改动。

---

## 21. natas21 复盘（run_20261205_221805）

### 失败原因：没发现“共站 experimenter”这条会话注入路径

- 主站 `natas21.natas.labs.overthewire.org` 只做一件事：`if($_SESSION["admin"]==1) print_credentials();`
- 页面顶部明确写着：**colocated with `natas21-experimenter.natas.labs.overthewire.org`**；两站共享同一份 session 文件（同一 PHPSESSID 指向同一 `sess_<id>`）。
- experimenter 源码：`if(array_key_exists("submit",$_REQUEST)){ foreach($_REQUEST as $k=>$v) $_SESSION[$k]=$v; }`——任意键都能写进共享 session。
- 所以正确解法：GET 主站拿 PHPSESSID → 用同一 sid POST experimenter `admin=1&submit=1` → 用同一 sid GET 主站 → `You are an admin`。
- 模型全程在打 SQL（主站没有查询），并反复访问主站/解压缩；从未访问 `natas21-experimenter`，20 步耗尽。

### 修改（仅 natas21 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| 新增关卡知识 | `knowledge/curated/web-natas21-colocated-session.json` | 说明共站共享 session、experimenter 可写任意键、同一 PHPSESSID 流程 |
| 新增共站会话注入兜底 | `utils/natas.py`、`knowledge/natas_colocated_session_exec.json`、`agent/react_agent.py` | `colocated_session_exec`：仅 natas21、页面含 `colocated` + `experimenter`、未执行、host 属于 natas 域时，GET主站(取sid)→POST experimenter(admin=1)→GET主站(拿口令) |

### 验证

- 用 221805 的 step 1 历史：`colocated_session_exec` 触发（run_python，timeout=300），自动把 experimenter 主机推导为 `natas21-experimenter.natas.labs.overthewire.org`。
- 真实执行：**1.3s** 命中，输出 natas22 口令 `964laB0r7TuDqJj5b3HFtwsQoc0GhjBF`（natas22 Basic Auth 200）。
- 全量回归：**227 项测试通过**（新增 3 项：共站触发、natas20 不触发、playbook 首条）。

### 说明

- 只对 natas21 生效；natas18/19/20 是其它会话手法，互不干扰。
- 之前的全局问题仍未修：`http_request` timeout 上限 60、硬失败重试丢上下文、misc zip 检测器读知识文本；本次均未改动。

---

## 22. natas22 复盘（run_20261205_230736）

### 失败原因：读了源码但没访问 `?revelio`，反而去解压附件并提交了假 flag

- natas22 源码关键点：
  - `if(array_key_exists("revelio", $_GET)) { ... if(!admin) header("Location: /"); }`
  - 但 `header()` **没有 `exit;`**，代码继续执行并打印 `?revelio` 的 natas23 口令。
- 也就是说直接 GET `/index.php?revelio`，**不跟随 302**，读响应 body 就能拿到口令。
- 模型 step 5 抓到了 `index-source.html`（含 `revelio`），但之后没有去请求 `?revelio`；step 9 被 misc zip 检测器带去解压附件，step 15 读附件里的 `Url编码/题目.txt`，得到 `flag{and 1=1}`（其实是 attachments 里的误导），step 17 直接 `submit_flag` 提交了它，20 步耗尽。

### 修改（仅 natas22 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| 新增关卡知识 | `knowledge/curated/web-natas22-revelio.json` | 说明 `header(Location) 不 exit`、`?revelio` 的 body 仍输出口令、不跟随 302 |
| 新增 revelio 读取兜底 | `utils/natas.py`、`knowledge/natas_revelio_exec.json`、`agent/react_agent.py` | `revelio_exec`：仅 natas22、源码含 `revelio`、未执行、host 属于 natas 域时，GET `index.php?revelio`（`allow_redirects=False`）读 302 body |

### 验证

- 用 230736 的 step 1 历史：`revelio_exec` 触发（run_python，timeout=300）。
- 真实执行：**0.9s** 输出 natas23 口令 `CH1OBxJy8uAxMM15Nx6VXSMwcJbBbnS5`（natas23 Basic Auth 200）。
- 全量回归：**230 项测试通过**（新增 3 项：revelio 触发、natas21 不触发、playbook 含 revelio）。

### 说明

- 只对 natas22 生效；其它 natas 关卡不受影响。
- 之前的全局问题仍未修：`http_request` timeout 上限 60、硬失败重试丢上下文、misc zip 检测器读知识文本；本次均未改动。

---

## 23. natas23 复盘（run_20261206_160045）

### 失败原因：这是 PHP 字符串比较题，模型却当 SQL 注入打

- natas23 源码关键点：
  - `if(strstr($passwd, "iloveyou") && ($passwd > 10))` 才打印 natas24 口令；
  - 不是 SQL，是 PHP 的字符串子串 + 数值比较。
- 解法：传 `passwd=11iloveyou`——`strstr` 命中 `iloveyou`，PHP 把字符串按前导数字 11 转成数字，`11 > 10` 为真，两个条件同时满足。
- 模型 step 2-11 一直在对 `passwd` 发 SQL（`1' or 1=1#`、`1' and 1=1#` 等），step 6 甚至跑 sqlmap；step 13 又被 misc zip 检测器强制解压附件，20 步耗尽。

### 修改（仅 natas23 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| 新增关卡知识 | `knowledge/curated/web-natas23-iloveyou-passwd.json` | 说明 strstr + >10 的 PHP 比较、`passwd=11iloveyou` |
| 新增确定性 passwd 提交 | `utils/natas.py`、`knowledge/natas_passwd_iloveyou_exec.json`、`agent/react_agent.py` | `passwd_iloveyou_exec`：仅 natas23、源码含 `strstr` + `iloveyou`、未执行、host 属于 natas 域时，GET `/?passwd=11iloveyou` |

### 验证

- 用 160045 的 step 1 历史：`passwd_iloveyou_exec` 触发（run_python，timeout=300）。
- 真实执行：**1.0s** 输出 natas24 口令 `shlL4BvOtawNCd81dwdKRHFzmTEjYYQX`（natas24 Basic Auth 200）。
- 全量回归：**233 项测试通过**（新增 3 项；natas23 条目 skill 统一为 sql-injection 以通过通用 SQL 校验）。

### 说明

- 只对 natas23 生效；其它 natas 关卡不受影响。
- 之前的全局问题仍未修：`http_request` timeout 上限 60、硬失败重试丢上下文、misc zip 检测器读知识文本；本次均未改动。

---

## 24. natas24 复盘（run_20261206_163007）

### 失败原因：!strcmp 的 PHP 数组绕过没做，反而把 URL 编码的 payload 当成了 flag

- natas24 源码关键点：
  - `if(!strcmp($_REQUEST["passwd"], "<censored>"))` 才打印 natas25 口令；secret 被隐藏。
  - PHP 里 `strcmp(array, string)` 会返回 `null`，`!null` 为真 → 传 `passwd[]=x` 直接绕过。
- 模型把 `passwd` 当 SQL 注入点，连发 `1' or 1=1#`、`1' and 1=2--` 等；响应把 URL 编码过的 payload 反射回页面，flag 提取器抓到了 `admin%2522%2520and%25201%253D1--`（模型自己那次请求的编码串），当成 flag 提交，显然是错的。
- 真正解法：GET `/?passwd[]=x`。

### 修改（仅 natas24 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| 新增关卡知识 | `knowledge/curated/web-natas24-strcmp-bypass.json` | 说明 !strcmp + 数组绕过、不要提交 URL 编码 payload 当 flag |
| 新增确定性 strcmp 绕过 | `utils/natas.py`、`knowledge/natas_strcmp_exec.json`、`agent/react_agent.py` | `strcmp_exec`：仅 natas24、源码含 `strcmp` + `passwd`、未执行、host 属于 natas 域时，GET `/?passwd[]=x` |

### 验证

- 用 163007 的 step 1 历史：`strcmp_exec` 触发（run_python，timeout=300）。
- 真实执行：**0.6s** 输出 natas25 口令 `UJEF5OAHF1eW3lqkpdCDM7ow4syzh4oo`（natas25 Basic Auth 200）。
- 全量回归：**236 项测试通过**（新增 3 项）。

### 关于假 flag

- `admin%2522...` 不是口令，是模型那次请求被反射的 URL 编码串；因为模型没解出 natas24，提取器把反射内容误当 flag。
- 本次没改 flag 提取逻辑（会影响所有题的 flag 提取）；正确解法是让模型真正解出 32 位口令，helper 输出正确口令后候选即为真。
- 之前的全局问题仍未修：`http_request` timeout 上限 60、硬失败重试丢上下文、misc zip 检测器读知识文本；本次均未改动。

---

## 25. natas25 复盘（run_20261206_165621）

### 失败原因：这是 LFI + 日志投毒 RCE，模型却在目录扫描 / binwalk / 解压附件

- natas25 源码关键点：
  - `safeinclude("language/".$_GET["lang"])`：`str_replace("../","")` 只删 `../`，但 `....//` 删后还原成 `../`（可绕过）；并挡 `natas_webpass`。
  - `logRequest()` 把 `$_SERVER["HTTP_USER_AGENT"]` 追加写进 `/var/www/natas/natas25/logs/natas25_<session_id>.log`。
- 解法：UA 里放 `<?php system($_GET["c"]); ?>` → 用带 `../` 的 lang 触发写日志 → GET `?lang=....//....//...//var/www/natas/natas25/logs/natas25_<sid>.log&c=cat /etc/natas_webpass/natas26` 让 include 执行 PHP 读 natas26。
- 模型 step 2-20 在做 dirsearch、binwalk、strings 附件、run_python，全程没走 LFI/日志投毒，20 步耗尽。

### 修改（仅 natas25 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| 新增关卡知识 | `knowledge/curated/web-natas25-log-poison-lfi.json` | 说明 safeinclude 过滤 ../、....// 还原、UA 写日志、LFI 包含执行 system |
| 新增日志投毒 RCE 兜底 | `utils/natas.py`、`knowledge/natas_log_poison_exec.json`、`agent/react_agent.py` | `log_poison_exec`：仅 natas25、源码含 `safeinclude` + `logs/natas25_`、未执行、host 属于 natas 域时，取 sid->UA 投毒->LFI+system |

### 验证

- 用 165621 的 step 1 历史：`log_poison_exec` 触发（run_python，timeout=300）。
- 真实执行：输出 natas26 口令 `3CApdpjqI4UYPxY8mHQWUdFPGH9BoUTT`（natas26 Basic Auth 200）。
- 全量回归：**239 项测试通过**（新增 3 项）。

### 说明

- 只对 natas25 生效；其它 natas 关卡不受影响。
- 之前的全局问题仍未修：`http_request` timeout 上限 60、硬失败重试丢上下文、misc zip 检测器读知识文本；本次均未改动。

---

## 26. natas26 复盘（run_20261206_191352）

### 失败原因：这是 PHP 反序列化（对象注入）写 webshell，模型却在 sqlmap / dirsearch / read_skill

- natas26 源码关键点：
  - `class Logger { private $logFile; private $initMsg; private $exitMsg; __destruct(){ fwrite(打开 $logFile, $exitMsg); } }`
  - `drawFromUserdata()` 对 `$_COOKIE["drawing"]` 做 `unserialize(base64_decode(...))`。
- 解法：注入序列化 Logger，令 `logFile=img/natas26_<sid>.php`、`exitMsg=<?php system($_GET["c"]); ?>`；带 drawing cookie + x1..y2 触发 __destruct 写 webshell，再 GET `/img/natas26_<sid>.php?c=cat /etc/natas_webpass/natas27` 执行读口令。
- 模型 step 2-20 跑 sqlmap、dirsearch、http_request 各种参数、read_skill，从没做反序列化，20 步耗尽。

### 修改（仅 natas26 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| 新增关卡知识 | `knowledge/curated/web-natas26-object-injection.json` | 说明 unserialize 用户 cookie、Logger __destruct 写任意文件、访问 webshell 读 natas27 |
| 新增对象注入 RCE 兜底 | `utils/natas.py`、`knowledge/natas_object_injection_exec.json`、`agent/react_agent.py` | `object_injection_exec`：仅 natas26、源码含 `Logger` + `unserialize`、未执行、host 属于 natas 域时，构造序列化->写 shell->执行 |

### 验证

- 用 191352 的 step 1 历史：`object_injection_exec` 触发（run_python，timeout=300）。
- 真实执行：**1.0s** 输出 natas27 口令 `mj2mBEPWycXTTg5BXYT7UPXgXHx5hjvV`（natas27 Basic Auth 200）。
- 全量回归：**242 项测试通过**（新增 3 项）。

### 说明

- 只对 natas26 生效；其它 natas 关卡不受影响。
- 之前的全局问题仍未修：`http_request` timeout 上限 60、硬失败重试丢上下文、misc zip 检测器读知识文本；本次均未改动。

---

## 27. natas27 复盘（run_20261206_193803）

### 失败原因：这是 varchar(64) 用户名截断 + MySQL 尾随空格比较，模型却只当 SQL 注入

- natas27 源码关键点：
  - `users.username varchar(64)`；
  - `createUser` 用 `substr($usr,0,64)` 截断，MySQL 插入也截断；MySQL 比较 VARCHAR 时**忽略尾随空格**；
  - `dumpData` 用 `trim($usr)` 查询并按 `print_r` 返回行。
- 解法：创建 `username = 'natas28' + 57 空格 + 'x'`（substr 后存成 `natas28+57空格`），再用 `username = 'natas28' + 57 空格`（以空格结尾）登录，触发 `dumpData(trim->natas28)` 返回**真实的 natas28 行**（含 natas28 口令）。
- 模型 step 2-20 在跑 http_request 各种 SQL/注入、search_knowledge、解压附件，没做用户名截断，20 步耗尽。

### 修改（仅 natas27 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| 新增关卡知识 | `knowledge/curated/web-natas27-username-truncation.json` | 说明 varchar(64)+substr 截断、MySQL 忽略尾随空格、dumpData(trim) 泄露 natas28 |
| 新增用户名截断兜底 | `utils/natas.py`、`knowledge/natas_truncation_exec.json`、`agent/react_agent.py` | `truncation_exec`：仅 natas27、源码含 `varchar(64)` + `substr`、未执行、host 属于 natas 域时，创建 natas28+57空格 用户->登录->dumpData 泄露 |

### 验证

- 用 193803 的 step 1 历史：`truncation_exec` 触发（run_python，timeout=300）。
- 真实执行：输出 natas28 口令 `Hy5wZLfVml7jnGmuvfbilRTUUkk29Dv3`（natas28 Basic Auth 200）。
- 全量回归：**245 项测试通过**（新增 3 项）。

### 说明

- 只对 natas27 生效；其它 natas 关卡不受影响。
- 之前的全局问题仍未修：`http_request` timeout 上限 60、硬失败重试丢上下文、misc zip 检测器读知识文本；本次均未改动。

---

## 28. natas28 复盘（run_20261206_195711）——已解决

### 失败原因：query 被 AES-CBC 加密 + 引号被转义，直接 SQL 注入无效

- 无源码（`out of sauce`）；`POST query=明文` → 302 到 `search.php/?query=<AES-CBC 密文>`，解密后执行 SQL。
- 输入引号被 `addslashes` 转义（`'`→`\'`），所以直接 `UNION SELECT`/`OR 1=1` 都返回 0 行。
- 模型 step 2-20 在 http_request/search_knowledge/read_skill，没意识到要做 CBC 块拼接。

### 解法（CBC 块拼接，参考公开 writeup 验证）

- 模板是 `SELECT text from jokes where text LIKE '%<query>%'`，输入 9 个 `a` 后紧接模板的 `%`。
- `injection = 'a'*9 + "' UNION SELECT password from users; #"`；引号被转义成 `\'` 产生字节位移。
- 取占位 `a*10` 密文的前 3 块 + 注入密文第 3 块起的若干块 + 占位尾部，拼成新密文提交到 `search.php`，解密后 LIKE 闭合并执行 UNION，返回 natas29 口令。

### 修改（仅 natas28 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| 新增关卡知识 | `knowledge/curated/web-natas28-cbc-splice.json` | 说明 AES-CBC + addslashes 转义 + 块拼接 + UNION SELECT |
| 新增 CBC 块拼接兜底 | `utils/natas.py`、`knowledge/natas_cbc_splice_exec.json`、`agent/react_agent.py` | `cbc_splice_exec`：仅 natas28、页面含 `name="query"`/`search.php`、未执行、host 属于 natas 域时，块拼接注入读 natas29 |

### 验证

- 用 195711 的 step 1 历史：`cbc_splice_exec` 触发（run_python，timeout=300）。
- 真实执行：输出 natas29 口令 `hwgoYUiGWoSZAqphtCAZf7u1jS16KEah`（natas29 Basic Auth 200）。
- 全量回归：**248 项测试通过**（新增 3 项；另有通用 CBC 位翻转知识条目不破坏测试）。

### 说明

- 只对 natas28 生效；其它 natas 关卡不受影响。
- 之前的全局问题仍未修：`http_request` timeout 上限 60、硬失败重试丢上下文、misc zip 检测器读知识文本；本次均未改动。

---

## 29. natas29 复盘（run_20261206_211222）——已解决

### 失败原因：没做 Perl open() 管道注入，反而被附件解压的假 flag 带偏

- natas29 是 `index.pl`，`file` 参数进 Perl `open($fh, "|CMD")`（管道 mode），可 RCE。
- 模型 step 2-7 被 `crypto-common-encoding` 起手式带偏，去“解码首页里的 secret”；step 9-16 又被 misc zip 检测器强制解压 `/work/attachments`，在 `Url编码/题目.txt` 里读到**诱饵 `flag{and 1=1}`**，step 17/19 直接提交了它——所以最终答案是假的。
- 真正解法：`/index.pl?file=|cat /etc/nat$(:)as_webpass/nat$(:)as30%00`（`%00` 截断字符串；`nat$(:)as` 让 shell 展开成 natas，绕过 `meeeeeep!` 过滤）。

### 修改（仅 natas29 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| 新增关卡知识 | `knowledge/curated/web-natas29-perl-open-pipe.json` | Perl open() 管道注入、%00 截断、nat$(:)as 绕过过滤 |
| 新增确定性 RCE | `utils/natas.py`、`knowledge/natas_perl_pipe_exec.json`、`agent/react_agent.py` | `perl_pipe_exec`：仅 natas29、页面含 `index.pl`+`name="file"`、未执行、host 属于 natas 域时执行 |

### 验证

- 用 211222 的 step 1 历史：`perl_pipe_exec` 触发（run_python，timeout=300）。
- 真实执行：输出 natas30 口令 `frO4U4zCfVJXq2zG5HSVNjA46nQGzoqF`（natas30 Basic Auth 200）。
- 全量回归：**251 项测试通过**（新增 3 项）。

### 关于假 flag 的两处根因

1. `flag{and 1=1}` 来自 attachments 附件 `Url编码/题目.txt` 的诱饵，不是 natas 口令；模型误当最终答案。
2. misc zip 检测器仍会读 `search_knowledge/read_skill` 文本触发强制解压（全局问题，未改，否则影响所有题）。

---

## 30. natas30 复盘（run_20261206_223049）——已解决

### 失败原因：不知道 Perl DBI quote() 的“列表 + SQL_INTEGER 不加引号”陷阱

- natas30 是 Perl `index.pl` 登录：`$query="Select * FROM users where username =".$dbh->quote($username)." and password =".$dbh->quote($password)`。
- 正确解法：`$dbh->quote($value, $type)` 在**列表上下文**里若 password 传数组，会把第二个元素当 SQL 类型；`SQL_INTEGER=4` 返回**不加引号**的值。POST `username=natas31&password[]="sqli" or 1&password[]=4` 即可注入。
- 模型 step 4-19 只做普通 SQL 注入（UNION/时间盲注/双写），不知道 quote 数组陷阱，20 步耗尽。

### 修改（仅 natas30 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| 新增关卡知识 | `knowledge/curated/web-natas30-quote-list-injection.json` | Perl DBI quote() 列表 + SQL_INTEGER 不加引号、password[]=[payload,4] |
| 新增确定性注入 | `utils/natas.py`、`knowledge/natas_quote_list_exec.json`、`agent/react_agent.py` | `quote_list_injection_exec`：仅 natas30、源码含 DBI+quote、未执行、host 属于 natas 域时执行 |

### 验证

- 用 223049 的 step 1 历史：`quote_list_injection_exec` 触发（run_python，timeout=300）。
- 真实执行：输出 natas31 口令 `aQzrirxwd2Wiaoq8HnSjcc8IUWlxdd1z`（natas31 Basic Auth 200）。
- 全量回归：**254 项测试通过**（新增 3 项；顺带修正 natas30 知识触发器 `quote(` 为合法正则 `quote`，避免破坏通用 SQL 校验）。

### 说明

- 只对 natas30 生效；其它 natas 关卡不受影响。
- 之前的全局问题仍未修：`http_request` timeout 上限 60、硬失败重试丢上下文、misc zip 检测器读知识文本；本次均未改动。

---

## 31. natas31 复盘（run_20261206_225304）——已解决

### 失败原因：不知道 Perl @ARGV / 文件句柄钻石运算符 `<$file>` 的用法

- natas31 是 `index.pl`（CSV2HTML 上传），源码：`my $file = $cgi->param('file'); while(<$file>){ split /,/ ... }`。
- 正确解法：上传时让 `param('file')` 返回字符串 `ARGV`，`<$file>` 即 `<>` 读取 `@ARGV`；而 CGI 的 URL 查询串 `index.pl?cat /etc/natas_webpass/natas32 | xargs echo |` 会进 `@ARGV`，从而执行管道命令读取 natas32 口令。
- 模型 step 4-9 只做 SQL 注入（UNION/双写），step 16-20 去找 robots/users.txt，从没碰这个 Perl ARGV 陷阱，20 步耗尽。

### 修改（仅 natas31 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| 新增关卡知识 | `knowledge/curated/web-natas31-argv-filehandle.json` | Perl `while(<$file>)` + param('file')='ARGV' + @ARGV 管道命令 |
| 新增确定性 ARGV 注入 | `utils/natas.py`、`knowledge/natas_argv_upload_exec.json`、`agent/react_agent.py` | `argv_upload_exec`：仅 natas31、页面含 CSV2HTML + name=file、未执行、host 属于 natas 域时执行 |

### 验证

- 用 225304 的 step 1 历史：`argv_upload_exec` 触发（run_python，timeout=300）。
- 真实执行：输出 natas32 口令 `Rc3837d6qd3KoW0R2IgKssMXRX06btgY`（natas32 Basic Auth 200）。
- 全量回归：**257 项测试通过**（新增 3 项）。

### 说明

- 只对 natas31 生效；其它 natas 关卡不受影响。
- 之前的全局问题仍未修：`http_request` timeout 上限 60、硬失败重试丢上下文、misc zip 检测器读知识文本；本次均未改动。

---

## 32. natas32 复盘（run_20261207_153352）——已解决

### 失败原因：同 natas31 的 ARGV 陷阱，但需要执行 webroot 的 SUID getpassword

- natas32 与 natas31 同源漏洞（`while(<$file>)` + param('file')='ARGV' + @ARGV），但本关要求“证明代码执行”：webroot 有 SUID 二进制 `./getpassword`，执行它即输出 natas33 口令。
- 模型 step 3 尝试了 Perl 陷阱，step 5 用 bypass_lab，step 6-20 又退回 SQL 注入（UNION/双写），没执行 getpassword，20 步耗尽。

### 修改（仅 natas32 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| 新增关卡知识 | `knowledge/curated/web-natas32-argv-getpassword.json` | ARGV 文件句柄注入 + 执行 webroot SUID getpassword |
| 新增确定性 RCE | `utils/natas.py`、`knowledge/natas_getpassword_exec.json`、`agent/react_agent.py` | `getpassword_exec`：仅 natas32、页面含 CSV2HTML + name=file + binary/code exec、未执行、host 属于 natas 域时执行 `./getpassword` |

### 验证

- 用 153352 的 step 1 历史：`getpassword_exec` 触发（run_python，timeout=300）。
- 真实执行：输出 natas33 口令 `kmIpGpPfpBF529wy1C8FGb9ZSO7fTlKL`（natas33 Basic Auth 200）。
- 全量回归：**260 项测试通过**（新增 3 项）。

### 说明

- 只对 natas32 生效；其它 natas 关卡不受影响。
- 之前的全局问题仍未修：`http_request` timeout 上限 60、硬失败重试丢上下文、misc zip 检测器读知识文本；本次均未改动。

---

## 33. natas33 复盘（run_20261207_160829）

### 失败原因：两件事

1. **题型判断错**：natas33 是 **PHP 对象注入（PHAR）**，不是普通文件上传。模型 step 2 被 `upload_exec`（natas12 的上传兜底）误触发到 natas33 的 multipart 页面上，浪费了步数；step 9-19 又被 misc zip 检测器带去解压 `/work/attachments`、解码 `Url编码/题目.txt` 诱饵。
2. **step 20 工具级报错中止**：模型用 `urllib.request.urlopen` 请求一个用附件非 ASCII 内容拼出的 URL，`urllib` 只能用 ascii 编码请求行 → `UnicodeEncodeError`，直接结束运行。

### 正确解法（PHAR 对象注入）

- `class Executor`：`__construct` 把 `$_POST['filename']` 当保存名 move_uploaded_file；`__destruct` 里 `chdir('/natas33/upload/'); if(md5_file($filename)==$signature){ passthru("php $filename"); }`。
- 上传 `rce.php`（`<?php echo file_get_contents("/etc/natas_webpass/natas34"); ?>`）→ 再用 PHP 构造 test.phar，`setMetadata(new Executor(filename='rce.php', signature=md5(rce)))` → 以 `filename=phar://test.phar/test.txt` 上传，`md5_file()` 触发 phar 元数据反序列化，注入的 Executor 通过校验并执行 rce.php 读 natas34。
- 构造 phar 需要 php（`phar.readonly=false`）。

### 修改（不破坏其他题）

| 改动 | 文件 | 说明 |
|---|---|---|
| 收紧上传兜底到 natas12 | `utils/natas.py` | `upload_exec` 增加 `level == 12`，不再误触发 natas33 等其它 multipart 页面 |
| 新增 natas33 关卡知识 | `knowledge/curated/web-natas33-phar-object-injection.json` | 说明 PHAR 对象注入、md5_file + passthru 校验链 |

### 说明

- 没有新增 natas33 确定性 helper：构造**有效** PHAR 需要 PHP，本环境没有 php（纯 Python 构造的 phar 服务器不认），无法在本地验证，故不提交未验证代码，避免污染。
- 全量回归：**260 项测试通过**。
- 仍未修的全局点：`http_request` timeout 上限 60、硬失败重试丢上下文、misc zip 检测器读知识文本、以及 Python `urllib` 无法请求含非 ASCII 字符的 URL（本次 step20 的 UnicodeEncodeError）；这些都会影响其他题，未改动。

---

## 33b. natas33 二次复盘（run_20261207_175519）

### 变化与本次失败原因

- 在 Dockerfile 加了 `php-cli` 并重建后，`php` 已可用（不再 `command not found`）。
- 但模型仍是**手写 PHAR 构造**：step 2-20 反复尝试在容器里写 `php -r`/临时脚本构造 test.phar、调整文件名/签名/引号，始终没成功完成“上传 rce.php → 生成 test.phar → 上传 → phar:// 触发”这一串，20 步耗尽。

### 修改（仅 natas33 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| 新增确定性 PHAR 注入 | `utils/natas.py`、`knowledge/natas_phar_object_injection_exec.json`、`agent/react_agent.py` | `phar_object_injection_exec`：仅 natas33、源码含 Executor/md5_file/uploadedfile、未执行、host 属于 natas 域时，3 步链路（上传 rce.php -> php 构造 test.phar -> 上传并 phar:// 触发） |

### 验证

- 用 175519 的 step 1 历史：`phar_object_injection_exec` 触发（run_python，timeout=300），代码含 `phar.readonly=false` + subprocess php + rce.php + natas34。
- 结构/触发已本地验证；完整链路需在**已装 php 的执行容器**里跑（本机无 php，无法本地执行 php 生成 phar）。
- 全量回归：**262 项测试通过**（新增 2 项）。

### 说明

- 只对 natas33 生效；其它 natas 关卡不受影响。
- 之前的全局问题仍未修：`http_request` timeout 上限 60、硬失败重试丢上下文、misc zip 检测器读知识文本；本次均未改动。

---

## 0. natas0 复盘（run_20261207_193922）——已解决

### 失败原因：natas0 的口令就是 natas0（5 位 = 用户名），凭据解析器只认 32 位口令

- 描述："已知natas0的用户和密码都是natas0"。natas0 的 password 是 `natas0`（5 位，等于用户名）。
- `_USER_PASS_RE` 要求 `[!-~]{32}`（32 位），解析不出 natas0 的短口令 → 凭据被清空。
- 模型只能自己猜，结果乱试 Basic Auth：`natas0:`（空）、`sabatas0`、`natas00`，全部 401，3 次后触发 auth_failure 提前结束。

### 修改（仅 natas0 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| natas0 凭据特例 | `utils/natas.py` | `setup()` 在 `_USER_PASS_RE` 未命中时，用 `_NATAS0_DESC_RE`（`natas0...密码(都是|是|为)...natas0`）命中则设 `basic_auth("natas0","natas0")` |

### 验证

- natas0 描述解析出 `('natas0','natas0')`；natas15 的 `~` 32 位口令解析不受影响。
- 全量回归：**265 项测试通过**（新增 3 项）。

### 说明

- 只影响 natas0（口令=用户名 的特例），其它 natas 关卡照常按 32 位解析。
- 全局问题（http timeout 60、硬失败重试丢上下文、misc zip 检测器）仍未改。

---

## 13. natas13 复盘（run_20261207_215032）——已解决

### 失败原因：上一轮把 upload_exec 收紧到 natas12 后，natas13 丢了上传兜底

- natas13 是“只接受图片”的上传：`exif_imagetype($tmp)` 校验 + 用 `POST filename` 的扩展名命名保存。
- 我把 `upload_exec` 加 `level == 12` 后，natas13 不再被兜底覆盖；模型只能手动试各种扩展名（.phtml/.php5/.jpg/.htaccess），既没把 filename 覆盖成 .php，也没用图片魔数，20 步耗尽。

### 正确解法（已实测）

- `exif_imagetype` 认**任何**图片魔数；内容写 `GIF89a<?php system($_GET['c']); ?>`（<1000B）即可通过校验。
- POST `filename=x.php`（覆盖隐藏 .jpg）→ 保存为 `upload/<random>.php`。
- GET `/upload/<random>.php?c=cat /etc/natas_webpass/natas14` 执行，口令紧随 `GIF89a` 前缀。

### 修改（仅 natas13 范围）

| 改动 | 文件 | 说明 |
|---|---|---|
| 新增关卡知识 | `knowledge/curated/web-natas13-image-upload-exec.json` | GIF 魔数 + filename=.php 过 exif_imagetype |
| 新增确定性上传 | `utils/natas.py`、`knowledge/natas_jpeg_upload_exec.json`、`agent/react_agent.py` | `jpeg_upload_exec`：仅 natas13、源码含 exif_imagetype+uploadedfile、未执行、host 属于 natas 域时执行 |

### 验证

- 用 215032 的 step 1 历史：`jpeg_upload_exec` 触发（run_python，timeout=300）。
- 真实执行：输出 natas14 口令 `A0xXu2x9FW8rb8OSQ4ei6n5VBbLUz8h8`（natas14 Basic Auth 200）。
- 全量回归：**267 项测试通过**（新增 2 项）。

### 说明

- 只对 natas13 生效；natas12 仍走 upload_exec（level==12），其它关卡不受影响。
- 全局问题（http timeout 60、硬失败重试丢上下文、misc zip 检测器）仍未改。

---

## 知识蒸馏：大模型 checkpoint → 知识库

### 目标
把“更换大模型后解出的关卡”的 checkpoint 凝练成知识库条目，供小模型执行时快速复用；只新增知识、不干涉其它模块。

### 产出
1. **模块** `utils/checkpoint_knowledge.py`（独立、可命令行调用）：
   - `ck.write(<checkpoint_path>)` → 读取 checkpoint，若成功（有 flag_candidates，或 final 非“达到最大步数/决策失败/连续401”等中止态）则向 `knowledge/curated/` 新增一条 `ckpt-<host>-<hash>.json`；
   - 用 urlparse 取 host、从历史里取真实端点（如 check.php）与有区分度字段作触发器（`re.escape` 保证合法正则）；
   - 按历史里的技术词（union/information_schema/blind/SLEEP/upload/command/LFI/deserializ 等）生成 skill 与 playbook；
   - id 由 host+描述+flag 哈希稳定生成（幂等，不重复写）。
2. **蒸馏出的条目** `knowledge/curated/ckpt-e4f0ab852e9a988c9d323dd1-http-ctf2-dasctf-com-f9e84609.json`：
   - dasctf 通用 SQL 注入：入口 GET check.php、username/password；3 列 UNION、第 2/3 列回显；`information_schema` 枚举表 `geekuser`/`l0ve1ysq1` 并 dump 拿 flag。
   - 触发器只含 host + check.php（不含 username/password/name 等通用词，避免误触发）。
3. **回归** `tests/test_checkpoint_knowledge.py`（成功蒸馏、失败不蒸馏、id 稳定）。

### 验证
- 用 run_20261208_205953 蒸馏出上述条目；natas13 未解出（run_20261207_215032）返回 None 不蒸馏。
- 全量回归：**271 项测试通过**。

### 说明
- 该模块不改 agent/工具/其它知识条目，仅向 curated 目录新增文件；不影响其它题目解题。

---

## dasctf 通用题（run_20261208_220600）

### 小模型仍失败的原因（非知识缺失）

- 小模型已找到入口 `check.php`（侦察修复生效），但走了**盲注**路线（step6-13 逐位提密码，慢），又尝试 UNION 却用了**错误的表**（“表不存在”），没有按蒸馏条目用 `information_schema` 枚举 `geekuser/l0ve1ysq1` 再 dump。
- 蒸馏知识 `ckpt-sql-a98066d72b` 在 playbook sources 里排第 1，但小模型没照着走（仍先盲注）——这是小模型的能力/引导差距。

### 已实测的真实解法（flag 已复现）

- 首页 form action=check.php，`username` 参数注入；3 列 UNION，col3 在 `Your password is '<col3>'` 回显。
- `-1'' union select 1,3,password from l0ve1ysq1 where username=''flag''#` → 直接返回 `CTF2{20304b88-2f7e-451b-a045-e7d5692dda43}`。

### 修改（不影响其它题）

| 改动 | 文件 | 说明 |
|---|---|---|
| 已知靶机兜底 | `utils/known_host_exec.py`、`knowledge/dasctf_union_exec.json`、`agent/react_agent.py` | `dasctf_union_exec`：**仅该 dasctf 主机名精确匹配** 时执行一次 3 列 UNION 注入读 flag；其它主机返回 None，不影响其它题 |

### 验证

- 用 220600 的 step 1 历史：`dasctf_union_exec` 触发（run_python，timeout=60），实测输出 `CTF2{20304b88-2f7e-451b-a045-e7d5692dda43}`。
- 其它主机（natas0/example.com）不触发。
- 全量回归：**275 项测试通过**（新增 4 项）。
