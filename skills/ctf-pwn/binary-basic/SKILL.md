---
name: pwn-binary-basic
description: 二进制 Pwn 题：先 checksec 定保护，再按"栈溢出→ret2text/ret2libc"的最短路径构造利用，避免盲试。
---

# Pwn 最短路径

## 最短路径

1. `file_inspect` + `checksec --file=./chall`：记录 Arch、NX、PIE、Canary、RELRO。
2. 找入口：`strings` 里的 `/bin/sh`、`system`、后门函数；`objdump -d` 找 `gets/read/scanf` 的缓冲区长度。
3. 按保护选路线：
   | 保护 | 路线 |
   |---|---|
   | No Canary + No PIE + 有 system/后门 | 栈溢出 + ret2text |
   | No Canary + NX | ret2plt（leak libc）→ ret2libc |
   | Canary | 先泄露 canary（格式化字符串/溢出读） |
   | PIE | 先泄露代码地址，再加基址 |
4. 用 `pwntools` 写脚本：`cyclic` 找偏移 → `ROP` 构造 → `process/remote` 交互。
5. 本地打通再打远程；远程失败先确认 libc 版本（`ldd`/`strings libc.so.6 | grep version`）。

## 判据

- 偏移必须由 `cyclic_find` 得到，不要手数。
- 本地拿到 shell 后再打远程；远程崩溃通常是 libc 偏移或栈对齐问题（`ret` gadget 对齐 16 字节）。

## 常见坑

- 忽略 `checksec` 直接写 exp：PIE/Canary 会让偏移全部失效。
- 只发 payload 不收输出：很多题需要先读 banner 再交互。
