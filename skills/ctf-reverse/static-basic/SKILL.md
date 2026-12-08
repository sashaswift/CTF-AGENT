---
name: reverse-static-basic
description: 逆向/ CrackMe 类题目，先静态定位校验逻辑，再用最小动态验证，避免无目的地读汇编。
---

# 逆向最短路径

## 最短路径

1. `file_inspect` + `strings_search(pattern="flag|ctf|correct|wrong|success")`：
   先找现成字符串和提示，很多题 flag 就在字符串或简单异或里。
2. 判断语言/框架，选工具：
   - C/C++ → `objdump -d` / `ghidra`（无 GUI 时用 `r2 -A -q -c 'afl'`）
   - Python 打包 → `pyinstxtractor` / `uncompyle6`
   - Java/Android → `jadx -d out app.apk`
   - .NET → `dnSpy`（无 GUI 用 `ilspycmd`）
3. 定位校验点：搜索失败提示字符串的交叉引用（`axt`），或 `strcmp/memcmp/strlen` 调用点。
4. 提取算法：把校验函数改写成 Python 复现；输入可控时用 `ltrace/strace` 或 `gdb` 断点在比较处看寄存器。
5. 有反调试/加壳先脱壳（`upx -d`），再回到第 2 步。

## 判据

- 找到"输入 → 变换 → 与常量比较"三件套，就说明定位成功。
- 复现脚本对**已知错误输入**必须返回"错误"，对候选 flag 返回"正确"，否则算法还没抄对。

## 常见坑

- 直接读 `main` 的汇编会淹没在库函数里；先 `strings` 再交叉引用。
- 把"字符串里出现 flag"当成答案——先确认它是不是被加密/校验过的中间值。
