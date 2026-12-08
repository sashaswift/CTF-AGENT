---
name: misc-forensics-basic
description: 图片/流量/压缩包/音频等取证题，按"文件链"顺序用最少步数挖出隐藏数据。
---

# 取证与隐写最短路径

## 最短路径（按成本递增）

1. `file_inspect` → 真实类型、大小、哈希；扩展名与实际类型不一致往往就是入口。
2. 字符串优先：`strings -n 6` 过滤 `flag|ctf|http|pass`；再 `exiftool` 看元数据（注释/作者/坐标）。
3. 结构异常：
   - 图片：`pngcheck`、`binwalk`、`zsteg -a`（PNG/BMP）、`steghide info`（JPG，常无口令）
   - 压缩包：`7z l`、伪加密（改 flag 位）、注释、文件名（CRC 爆破）
   - PDF：`pdf-parser`、内嵌 JS/附件
   - 流量：`tshark -r x.pcap -q -z follow,tcp,ascii,0`、导出对象 `--export-objects http,out`
4. 隐写失败再考虑：LSB、频谱图（音频）、`foremost`/`binwalk -e` 提取嵌套文件。

## 判据

- 每一步都要有"新文件/新字符串/新对象"产出；没有产出就换下一步，不要重复跑同一条命令。
- 提取出的东西先 `file` 再决定下一步（常见是 zip → 图片 → 文本 的链）。

## 常见坑

- 只看图片不看尾部：`binwalk` 往往在文件尾发现 zip。
- 流量包直接 strings 找 flag 常常不够，要按流重组（follow stream）。
- 压缩包"伪加密"：看 local header 的通用标志位，不是密码问题。
