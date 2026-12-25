---
id: code-analysis-reverse-windows-sage-chacha20-tail-c2-config-decrypt
title: Sage 2.0 样本尾部 ChaCha20 加密 C2 配置：32 字节 key 与 0x19 字节密文相邻存放，零 nonce 解密出域名后缀并与硬编码前缀拼接
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: sage-tail-chacha20-c2-config-decrypt
tags:
- windows
- ransomware
- chacha20
- c2-config
- malware-analysis
- static-analysis
- crypto
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1528
  verified_at: '2026-12-22T12:03:42+08:00'
  notes: 已对照原文与图核对：尾部 0x3C000 起 0x19 字节密文+长度+32 字节 key、8 字节零 nonce ChaCha20 解密、SetFilePointer -0x2800/ReadFile 0x2800、硬编码前缀+后缀拼接均一致；原卡内真实 C2 域名/前缀 IOC 已全部替换为占位符（别名/正文/PoC/检测段），复核无残留；dedup 复核非同链；未执行样本
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-sage-chacha20-tail-c2-config-decrypt/
draft: false
kb_aliases:
- Sage C2 配置解密
- 样本尾部 ChaCha20 解密
- 文件尾 key+密文 配置
- 尾部密文解出域名后缀
- ChaCha20 零 nonce 解 C2
- 硬编码前缀 + 解密后缀
---

## 一句话结论

Sage 2.0 把 C2 域名的后缀部分用 ChaCha20 加密后存在样本文件尾部：密文（0x19 字节）与其长度、紧随其后的 32 字节 ChaCha20 key 相邻存放，用 8 字节全零 nonce 解出空格分隔的两个域名后缀（真实域名已隐去，形如 `<suffix1>.com` 与 `<suffix2>.com`），再与样本内硬编码的前缀（如 `<prefix>`）拼接即得完整 C2 域名 `<prefix>.<suffix1>.com` / `<prefix>.<suffix2>.com`。

## 原理

- **配置藏法**：明文域名后缀不直接出现在字符串里；程序打开自身（原文代码 `CreateFile` 自身路径 + `SetFilePointer` 定位到尾部 + `ReadFile` 读 0x2800 字节）读回尾部数据，再取其中密文与 key 解密（原文正文称 salsa20，实际 Python 代码用 ChaCha20 且 nonce 为 8 字节零值）。
- **尾部布局**（原文内存/文件视图）：偏移 0x3C000 起 0x19 字节密文 `1D A3 F3 7D ... 11 E8`，随后是长度 DWORD `19 00 00 00`，再往后 32 字节 key `2E 4B 59 D7 A3 9B FC BC 3E A1 CD 70 60 BF B9 BB 15 F7 EB 9F BA E3 3E E0 4B 34 4E F1 6B 7E 06 DF`（key 前还有 0xF8 一字节）。
- **拼接方式**：解密结果是两个 `.com` 域名后缀（空格分隔，真实域名已隐去）；样本里另有硬编码前缀（原文截图可见一段 16 字符随机前缀），前缀 + "." + 后缀组成两个完整 C2 域名；勒索信里显示的地址前缀会随受害者/样本而变（勒索信截图中是另一段随机前缀 + 同一后缀）。
- **为什么这样设计**：静态字符串搜索看不到完整域名；后缀加密且与 key 同放尾部，分析者需先定位读取尾部与解密逻辑才能还原 C2，同时攻击者可只更换尾部密文/key 而不改代码。

## 触发条件

- 拿到 Sage 2.0 样本文件（或能读取其尾部字节）。
- 已知尾部密文与 key 的偏移（可静态定位 `SetFilePointer`/`ReadFile` 读尾逻辑或按特征搜索 0x19 长度与 32 字节 key）。
- 解密用 ChaCha20（8 字节 nonce=0）；原文 Python 片段使用 PyCryptodome `ChaCha20.new(nonce=b"\0"*8, key=...)`。

## 利用步骤

1. 在 IDA/OllyDbg 定位读自身尾部的代码（`CreateFile` 自身 → `SetFilePointer` 到 `-0x2800`/文件尾 → `ReadFile` 0x2800 字节）。
2. 在尾部缓冲区中找到 0x19 字节密文与紧随的 32 字节 key（原文偏移 0x3C000 起）。
3. 用 ChaCha20（8 字节零 nonce，key=32 字节）解密 0x19 字节密文，得到空格分隔的两个域名后缀串（真实值已隐去）。
4. 在样本中搜索硬编码前缀（原文截图可见一段随机字符前缀），与后缀拼接得到完整 C2 域名。
5. 把域名喂给情报/沙箱/封禁流程；若做流量分析可配合 DNS 与 UDP 监听。

## PoC

原文给出的解密脚本（Python 2 风格，PyCryptodome）：

```python
from Crypto.Cipher import ChaCha20
secrect = '\x2E\x4B\x59\xD7\xA3\x9B\xFC\xBC\x3E\xA1\xCD\x70\x60\xBF\xB9\xBB\x15\xF7\xEB\x9F\xBA\xE3\x3E\xE0\x4B\x34\x4E\xF1\x6B\x7E\x06\xDF'
cipter_code = '\x1D\xA3\xF3\x7D\xB2\x3D\x85\x66\x9D\x67\x2B\xDA\x6A\x9A\x51\x58\x64\x4A\x4F\x03\xC1\x1B\x7D\x11\xE8'
nonce = '\x00\x00\x00\x00\x00\x00\x00\x00'
cipher = ChaCha20.new(nonce=nonce, key=secrect)
print cipher.decrypt(cipter_code)   # -> "<suffix1>.com <suffix2>.com"（真实域名已隐去）
```

说明：原文正文写作 salsa20，实际代码为 ChaCha20（8 字节 nonce）；密文长度 0x19（25 字节）与解密结果含尾部填充相符。未执行原文样本。

## 变体与关联

- 关联：[[code-analysis-reverse-windows-sage-ransomware-three-party-curve25519-chacha20]]——同一家族的加密方案（curve25519 三方协商 + ChaCha20 文件加密）；本卡只取 C2 配置解密。
- 关联：[[code-analysis-reverse-windows-gandcrab43-rsa-key-registry-gandrab-key-krab-ransom-lock]]（XOR 5+Salsa20 解 RSA 公钥）、[[code-analysis-reverse-windows-dridex-c2-table-signature-extraction]] 等其他样本配置/C2 提取卡。
- 变体：若密文/key 被换位置或改为别的流密码，按尾部读回逻辑与 key 长度（32 字节）重新定位；8 字节 nonce 是原始 ChaCha20（非 XChaCha20）。
- 边界：需要样本本体；仅还原配置，不能解密文件。

## 检测与防御

- 检测：进程读取自身文件尾部并调用 ChaCha20；样本尾部高熵 0x19 字节 + 32 字节 key 结构；DNS 查询解密出的两个 `.com` 后缀类域名（`<prefix>.<suffix>` 形态）；内存中出现解密后的域名后缀串。
- 防御：DNS 层封禁已知后缀与 IOC；EDR 监控进程读自身尾部 + 解密行为；沙箱提取配置后阻断 C2。
- 取证：尾部密文/key 可作为家族指纹；勒索信中出现的完整 C2 前缀可交叉验证。
