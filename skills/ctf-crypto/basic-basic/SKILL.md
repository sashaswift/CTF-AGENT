---
name: crypto-basic
description: 授权 CTF 中的对称加密、哈希、编码与分组密码攻击（AES-CBC/ECB、XOR、RC4、MD5/SHA、base 系列）。
---

# 对称加密、哈希与编码

## 最短路径（识别 → 攻击 → 出明文）

1. **先识别算法**：给 ciphertext/key/iv/mode，判断是 AES-CBC/ECB、XOR、RC4 还是纯编码。
2. **AES-CBC**：改 IV 可控首个分组明文；padding oracle（解密结果可通过 oracle 判别）；已知明文异或推 key 流。
3. **AES-ECB**：字节翻转/重排；相同明文块相同密文（识别 ECB 用两个相同块）。
4. **XOR**：密钥复用（已知明文异或、多密文互异或、猜单字节），RC4 密钥复用同理。
5. **哈希**：MD5/SHA-1 长度扩展（补 padding 续长度）；弱比较 `==` 的 `0e` 魔法哈希。
6. **常见编码**：base64/hex/rot13/url 多层嵌套，先识别逐层解。

## 常见坑

- AES 的 padding oracle：用解密成功/失败做 1-bit oracle，逐字节推中间态；注意密文要可改且服务端回显差异。
- XOR 单字节：对空格/常见词打分选 key；多字节密钥用重合指数或已知明文。
- 长度扩展：已知 `md5(secret + message)` 且知道 len(secret)，可伪造 `message + padding + suffix`。
- 纯编码别当成加密：先 base64/hex 解一层看是不是可读文本或 `flag`。
