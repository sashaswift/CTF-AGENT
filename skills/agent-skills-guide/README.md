# Agent Skills Guide

一个中文 Skill，用于帮助理解、设计、编写和迭代符合 Agent Skills 格式的技能包。

## 安装

将 `agent-skills-guide/` 目录放入所用 Agent 支持的 skills 目录。不同宿主的发现路径和调用方式不同，请以对应产品文档为准。

## 文件

- `SKILL.md`：触发说明、创建流程、核对清单和维护建议。

## 可选：技能自带分析器（`detectors.py`）

技能目录里可以再放一个 `detectors.py`，用于把"题型专属的确定性推断"沉淀在技能内，
而不是写进通用组件（`utils/facts.py` 只负责收集响应指纹/基线/停滞并渲染结论）。

约定：

```python
# skills/<大类>/<技能名>/detectors.py
def analyze(history: list[dict], facts: dict) -> list[dict | str]:
    """返回要展示给决策模型的结论。

    history: 已完成的步骤（含 action / action_input / tool_result / observation）
    facts:   通用事实板（responses / filters / stale_steps / steps_left ...）
    返回项可以是字符串，或 {"id": ..., "text": ..., "data": {...}}
    """
```

- `text` 会出现在提示词的"已知事实"段落，`data` 合并进 `facts["skill_notes"]["data"]`；
- 只有当前**路由推荐 / 已加载 / 起手式命中**的技能才会被加载，无关技能不参与；
- 单个分析器抛异常只记日志，不影响主流程；
- 分析器是仓库自带代码，属于可信代码；不要在里面做网络请求或执行外部命令。

已提供示例：`skills/ctf-web/sql-injection/detectors.py` 会从历史里找出"产生非基线响应的
union 请求"，据此推断可用闭合符（`"` 或 `'`），避免模型反复用错引号。
