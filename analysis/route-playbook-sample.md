# 改造后的提示词片段（题型路由 + 知识库起手式）

```
题型路由：
题型判定：web-sql（置信度 0.8）
建议技能：sql-injection（先用 read_skill 加载它）
  - 依据：响应线索命中 web-sql: admin, password

起手式（来自知识库的已验证流程，按顺序执行，预计 8 步内完成）：
  1. 记录失败页/成功页判据（状态码、长度、摘要），区分 500=SQL错误、基线长度=0行、变长=回显
  2. 用 sleep(3) 时间盲注确认哪个参数真的进了 SQL（无延迟就换参数/换引号上下文，不要继续换 payload）
  3. 拿到过滤器源码后先用 bypass_lab 求双写 payload（oorr/ununionion/seselectlect），再按原编码发送
  4. 确认回显列数后，一次 union 直接读库名+表名，再读列名，最后读数据；空表立刻换下一张表
  5. 能回显时优先 load_file 读 index.php / flag.php，直接从源码确认登录判定与 flag 位置
  6. 若判定在 PHP 侧（md5），把管理员口令整表导出并还原明文，再用真实凭据登录，不要继续伪造 union 行
  相关技能：sql-injection

已知事实（由程序从历史自动提取，可直接引用，不必重复验证）：
暂无。
```

## 技能目录（当前覆盖 13 个，跨 5 个大类）

```
- crypto-rsa-basic（ctf-crypto）: 给出 n/e/c（或 pem、明文密文对）的 RSA 题，按"先看参数形状再选攻击"的顺序用最少步数拿到明文。
- misc-forensics-basic（ctf-misc）: 图片/流量/压缩包/音频等取证题，按"文件链"顺序用最少步数挖出隐藏数据。
- pwn-binary-basic（ctf-pwn）: 二进制 Pwn 题：先 checksec 定保护，再按"栈溢出→ret2text/ret2libc"的最短路径构造利用，避免盲试。
- reverse-static-basic（ctf-reverse）: 逆向/ CrackMe 类题目，先静态定位校验逻辑，再用最小动态验证，避免无目的地读汇编。
- auth-session（ctf-web）: 授权 CTF 中登录、对象编号、角色、Cookie 或 JWT 线索，用于验证越权、会话和业务逻辑问题。
- command-template-injection（ctf-web）: 授权 CTF 中输入进入 shell、表达式求值或服务端模板时，区分命令注入与模板注入并进行最小验证。
- deserialization（ctf-web）: 授权 CTF 中存在 serialize/unserialize、对象恢复或不安全数据解码源码，分析类型、校验与对象生命周期。
- file-inclusion（ctf-web）: 授权 CTF 的 file、path、template 参数或 include/readfile 源码线索，用于验证文件包含、路径穿越和源码读取。
- file-upload（ctf-web）: 授权 CTF 中存在上传入口、扩展名或内容校验时，验证上传处理、存储与访问行为。
- source-disclosure（ctf-web）: CGI 返回源码/备份/403 差异，或需要确认后端查询与判定逻辑时，用最短路径拿到真实源码或 flag 文件。
- sql-injection（ctf-web）: 授权 CTF 中查询、登录、筛选参数出现数据库相关差异时，验证 SQL 注入并依据证据选择后续实验。
- ssrf（ctf-web）: 授权 CTF 中 URL 抓取、图片代理、回调或预览功能，用于判断服务端请求与 URL 解析限制。
- xss（ctf-web）: 授权 CTF 中输入进入 HTML、属性、脚本或 DOM，验证反射型、存储型和 DOM XSS 的上下文及执行条件。
```