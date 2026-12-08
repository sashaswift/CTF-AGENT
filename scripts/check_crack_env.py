"""检查口令爆破环境：工具、字典真实性、以及最小可用的 python 爆破路径。

用途：在 ctf-target 容器（或本机）里运行，快速回答
"到底有没有可用的字典/爆破链"。核心结论：
- 只要有任意一份字典 + python3(hashlib)，就能爆破 md5；
- john/hashcat 只是加速器；没有也不代表不能爆破。

用法：
    python3 scripts/check_crack_env.py
    python3 scripts/check_crack_env.py --hash 35f1eeffabbb28113be22ca2eb810d6a
    python3 scripts/check_crack_env.py --crack --wordlist /path/to/dict.txt --hash <h>
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
from pathlib import Path

DICT_CANDIDATES = [
    "/usr/share/wordlists/rockyou.txt",
    "/usr/share/wordlists/rockyou.txt.gz",
    "/usr/share/john/password.lst",
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/hashcat/rules/",          # 目录，仅探测存在性
]

SELF_TEST_HASH = hashlib.md5(b"123456").hexdigest()   # e10adc3949ba59abbe56e057f20f883e


def check_tools() -> None:
    print("== 工具 ==")
    for tool in ("john", "hashcat", "openssl", "python3", "strings"):
        found = shutil.which(tool)
        print(f"  {tool:<9}: {'OK (' + found + ')' if found else '未安装'}")


def check_dictionaries() -> None:
    print("== 字典 ==")
    real = []
    for path in DICT_CANDIDATES:
        p = Path(path)
        if not p.exists():
            continue
        if p.is_dir():
            print(f"  {path:<46} 目录存在")
            continue
        # 行数 = 字典是否"真"的关键（rockyou 真实约 14.3M 行；Dockerfile 回退的 password.lst 只有 ~3.6k）
        try:
            n = sum(1 for _ in open(path, errors="ignore"))
        except OSError:
            n = -1
        kind = ""
        if path.endswith("rockyou.txt"):
            kind = "（真实 rockyou ≈ 1430 万行；若只有几千行说明是回退版）"
        elif path.endswith("password.lst"):
            kind = "（john-data 自带小字典，~3.6k 行）"
        print(f"  {path:<46} {n:>10,} 行{kind}")
        if n > 1000:
            real.append(path)

    if not real:
        print("  >>> 没有找到像样的字典！爆破链路会失效。请先安装字典（见脚本底部注释）。")


def python_crack(wordlist: str, target: str, limit: int = 20_000_000) -> str | None:
    """用 python 流式 md5 对字典逐行比对（纯 CPU，无需任何外部工具）。"""
    path = Path(wordlist)
    if not path.is_file():
        print(f"  [python_crack] 字典不存在: {wordlist}")
        return None
    seen = 0
    with open(path, "rb") as f:
        for raw in f:
            w = raw.strip()
            if not w:
                continue
            if hashlib.md5(w).hexdigest() == target:
                return w.decode("utf-8", "replace")
            seen += 1
            if seen >= limit:
                break
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hash", default="", help="要爆破的 32 位十六进制 md5")
    parser.add_argument("--wordlist", default="", help="指定字典路径；默认自动挑选")
    parser.add_argument("--crack", action="store_true", help="对给定 hash 做一次 python 流式爆破")
    parser.add_argument("--selftest", action="store_true", help="用 md5('123456') 自测 python 爆破路径")
    args = parser.parse_args()

    check_tools()
    check_dictionaries()

    if args.selftest:
        print("\n== 自测：python 流式 md5 ==")
        self_target = SELF_TEST_HASH
        wordlist = args.wordlist or "/usr/share/wordlists/rockyou.txt"
        hit = python_crack(wordlist, self_target)
        if hit is None and not Path(wordlist).is_file():
            # 环境里没有字典时，用临时小表证明"python 爆破路径本身可用"。
            import tempfile
            tmp = Path(tempfile.gettempdir()) / "ctf_selftest.txt"
            tmp.write_text("admin\n123456\npassword\n", encoding="utf-8")
            wordlist = str(tmp)
            hit = python_crack(wordlist, self_target)
            print(f"  （环境无字典，用临时小表验证机制）")
        print(f"  md5('123456')={self_target}，用 {wordlist} 比对 -> {hit!r} "
              f"({'OK，python 爆破路径可用' if hit == '123456' else '未命中'})")

    if args.crack and args.hash:
        target = args.hash.lower()
        wordlist = args.wordlist
        if not wordlist:
            for cand in DICT_CANDIDATES:
                if Path(cand).is_file() and Path(cand).stat().st_size > 10_000:
                    wordlist = cand
                    break
        if not wordlist:
            print("  未找到可用字典；先安装字典再 --crack")
            return 2
        print(f"\n== 爆破 {target}（{wordlist}）==")
        import time
        t0 = time.time()
        hit = python_crack(wordlist, target)
        if hit:
            print(f"  >>> HIT: {hit!r}  （耗时 {time.time() - t0:.1f}s）")
        else:
            print(f"  NOTFOUND（遍历完成/达到上限，耗时 {time.time() - t0:.1f}s）")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# 安装建议（在 ctf-target 容器内，root）：
#   apt-get update && apt-get install -y john john-data hashcat
#   # 下载真实 rockyou（约 14M 行）：
#   wget -q -O /tmp/rockyou.tar.gz https://github.com/danielmiessler/SecLists/raw/master/Passwords/Leaked-Databases/rockyou.txt.tar.gz
#   tar -xzf /tmp/rockyou.tar.gz -C /usr/share/wordlists --strip-components=1 2>/dev/null || true
#   # 验证行数（应 ~1430 万，不是 ~3600）：
#   wc -l /usr/share/wordlists/rockyou.txt
#   # john 常见格式名：Raw-MD5；报 "Unknown ciphertext format" 时依次试 raw-md5 / md5：
#   echo -n '35f1...' > /tmp/h.txt
#   john --format=Raw-MD5 --wordlist=/usr/share/wordlists/rockyou.txt /tmp/h.txt
