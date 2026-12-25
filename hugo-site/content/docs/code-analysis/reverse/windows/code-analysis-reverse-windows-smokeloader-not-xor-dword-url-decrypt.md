---
id: code-analysis-reverse-windows-smokeloader-not-xor-dword-url-decrypt
title: Smoke Loader 字符串/URL 解密：四常量 XOR（dword 0x3604AEB8 的 4 个字节）后按位取反，可化简为单字节 XOR 0xDB
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: smokeloader-not-xor-dword-string-decrypt
tags:
- windows
- malware-analysis
- xor
- bit-not
- string-decryption
- c2
- reverse-engineering
- smoke-loader
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-19'
verification:
  verified_by: V1385
  verified_at: '2026-12-19T12:41:51+08:00'
  notes: 已对照原文公式与截图密文字节核对 XOR 常量折叠为 0xDB 及 http://j 前缀一致；dedup 仅自身 duplicate，related 为其他 XOR 解密卡不同常量/结构；未实机复现
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-smokeloader-not-xor-dword-url-decrypt/
draft: false
kb_aliases:
- Smoke Loader 字符串解密
- NOT XOR 字符串解密
- xorKeyForUrl 0x3604AEB8
- xor 0x36 0x04 0xAE 0xB8 not
- C2 URL 字符串解密
---

## 一句话结论

样本内嵌的 URL/字符串字节用 `decrypted_byte = NOT (encrypted_byte XOR 0x36 XOR 0x04 XOR 0xAE XOR 0xB8)` 逐字节还原：4 个常量正是 `xorKeyForUrl dd 3604AEB8h` 这个 dword 的 4 个字节，四者异或可合并为 0x24，再按位取反整体等价于单字节 `XOR 0xDB`（`plain = enc ^ 0xDB`）；按此批量解出 encodedUrl 即 C&C 地址 `http://jma-go.jp/js/metrology/jma.php`。

## 原理

- 密文以 `db` 字节串内嵌（encodedUrl，长度前置 `db 25h` 等），旁边 `xorKeyForUrl dd 3604AEB8h` 是 32 位的「异或密钥」常量。解密循环对每个密文字节依次 XOR 该 dword 的 4 个字节，再按位取反。
- 化简：`b ^ 0x36 ^ 0x04 ^ 0xAE ^ 0xB8 = b ^ 0x24`；`~x = x ^ 0xFF`；所以 `plain = b ^ 0x24 ^ 0xFF = b ^ 0xDB`（单字节异或）。
- 验证（原文密文开头）：`0B3h 0AFh 0AFh 0ABh 0E1h 0F4h 0F4h 0B1h` → `h t t p : / / j`（`0xB3 ^ 0xDB = 0x68`）。
- 为什么能解：全部运算都是逐字节的 GF(2) 线性变换（XOR、取反），无位置依赖与非线性，密钥可折叠成 1 字节。

## 触发条件

- 样本里有 `db` 字节串 + 一小段循环执行上述公式的代码（或等价指令），常出现在 C2 URL、User-Agent、互斥体名等。
- 密文完整可读（静态 dump/资源提取）。

## 利用步骤

1. 反汇编里找对同一字节连续的 `xor ..., 0x36 / 0x04 / 0xAE / 0xB8` 加 `not` 的循环，或读 `xorKeyForUrl` 这类 dword 常量。
2. 折叠常量：`k = 0x36 ^ 0x04 ^ 0xAE ^ 0xB8 = 0x24`，再与 0xFF 合成 `key = 0x24 ^ 0xFF = 0xDB`。
3. 对密文字节串做 `bytes(b ^ 0xDB for b in enc)` 得明文 URL。
4. 也可反过来：已知明文前缀（如 `http://`）时用 `enc ^ pt` 求 key 再解全文。

## PoC

```python
# 原文 encodedUrl 前 8 个密文字节
enc = bytes.fromhex('B3AFAFABE1F4F4B1')
key = 0x36 ^ 0x04 ^ 0xAE ^ 0xB8 ^ 0xFF     # = 0xDB
print(bytes(b ^ key for b in enc))           # b'http://j'
```

按同一 key 解完整串，原文结果为 `http://jma-go.jp/js/metrology/jma.php`（Smoke Loader 的 C&C URL）。

## 变体与关联

- 同类：XOR+NOT 密钥折叠类字符串解密 [[code-analysis-reverse-windows-autoit-a3x-xor-not-keyfold-decrypt]]；其它字符串解密 [[code-analysis-reverse-windows-asyncrat-string-decrypt-mutex-tls-c2]]。
- 变体：多字节循环异或、加密前还有加法/ROL 等时，先按同样思路把线性部分折叠。
- 边界：若每条指令 XOR 的常量随位置变化，则不能折叠成单字节。

## 检测与防御

- 检测：静态查 `xor reg, imm` 的 0x36/0x04/0xAE/0xB8 常量序列、或 `xorKeyForUrl` 这种 dword + `not` 的循环；可写 YARA。
- 分析意义：解密出 C2 URL 后可做 IOC 阻断与关联样本。
