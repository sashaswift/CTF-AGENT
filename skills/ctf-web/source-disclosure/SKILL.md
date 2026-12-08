---
name: source-disclosure
description: CGI 返回源码/备份/403 差异，或需要确认后端查询与判定逻辑时，用最短路径拿到真实源码或 flag 文件。
---

# 源码泄露与文件读取

## 最短路径（3 步内）

1. **先判断入口是不是"故意回显源码"**：登录失败页若出现 `<?php` 高亮代码，说明存在 leak 分支，
   先记录它到底显示了哪几行（通常只有 `waf()`），不要在这里反复抓同一个页面。
2. **有 SQL 回显时，直接读文件**（比翻目录快一个数量级）：
   - `union select 1,load_file('/var/www/html/index.php'),3#`
   - 常见目标：`index.php`、`flag.php`、`/flag`、`/flag.txt`、`/etc/passwd`
   - 注释符按传输方式写：urlencoded body 用 `%23`，浏览器/表单用字面 `#`
3. `load_file` 返回 NULL 时查权限，而不是继续猜路径：
   - `select 1,@@secure_file_priv,3#`、`select 1,current_user(),3#`
   - 有 FILE 权限但 `secure_file_priv` 限定目录时，只能读该目录。

## 目录/备份探测（第 4 步以后才做）

- 判据是**状态码差异**：`403`（存在但禁止）≠ `404`（不存在）。先试 `index.phps`、`index.php.bak`、
  `index.php~`、`.index.php.swp`、`www.zip`、`backup.zip`、`.git/HEAD`。
- `403` 绕过常见套路：`/index.phps/..`、`//index.phps`、大小写、`%2e`；但**先确认 403 页里有没有线索**。
- 目录扫描只在"没有源码回显、也没有 SQL 读取能力"时才有价值；不要用它替代第 2 步。

## 常见坑

- 把"0 行/空表"当成"源码泄露分支"：同一入口 `500` 才是 SQL 错误，基线长度是 0 行。
- 只抓一次页面就下结论：源码可能被 `highlight_file` 截断，先 `tail -c 900` 看尾部。
- 附件/容器里已有源码时，优先读本地 `/work`，不要在目标上盲扫。
