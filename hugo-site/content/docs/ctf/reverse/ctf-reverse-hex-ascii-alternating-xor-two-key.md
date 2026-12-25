---
id: ctf-reverse-hex-ascii-alternating-xor-two-key
title: 程序输出的十六进制串转 ASCII 后按奇偶位交替异或两个 1 字节密钥（偶数位 ^0x2D、奇数位 ^0x2C）：hex 解码 + 双密钥轮换 XOR 自反还原 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: hex-ascii-alternating-two-key-xor-decode
tags:
- ctf
- reverse
- xor
- hex
- ascii
- alternating-key
- static-analysis
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1441
  verified_at: '2026-12-20T21:40:43+08:00'
  notes: '已对照原文全文与图 25-28 核对：图26 程序输出 ''welcome, here is your identification, please keep it in your pocket: 4b404c4b5648725b445845734c735949405c414d5949725c45495a51''；图27 十六进制框为 0x4b0x40...0x410x4d...0x51（含 0x41），ASCII 得 K@LKVHr[DXEsLsYI@\AMYIr\EIZQ（28 字节）；原文脚本按 i%2 交替 ^0x2D/^0x2C。已修正两处事实错误：卡内 tup 漏字母 A（27 字符）已改为与 hex 一致；''34 个可打印字符/34 字节'' 改为 28。已按本篇匿名化要求去除 flag 花括号写法字样与明文首两字符提示。修正后 PoC 已本地实算输出原文答案（验证通过）。未验证点：原文无反汇编，密钥与周期来自原文脚本。'
url: /docs/ctf/reverse/ctf-reverse-hex-ascii-alternating-xor-two-key/
draft: false
kb_aliases:
- 奇偶位交替异或
- 0x2D 0x2C 轮换 XOR
- 十六进制串转 ASCII 异或
- 双密钥轮换 XOR
- hex 输出识别 XOR
---

## 一句话结论

二进制运行后打印一行十六进制串（`4b404c4b5648725b445845734c735949405c414d5949725c45495a51`），按 ASCII 逐字节解码得到 `K@LKVHr[DXEsLsYI@\AMYIr\EIZQ`——全部是可打印字符但语义是乱码；它是 flag 每个字符与**按下标奇偶交替轮换的两个 1 字节密钥**异或的结果（偶数位 ^0x2D、奇数位 ^0x2C），因 XOR 自反，逐位用同样密钥异或一次即得明文 flag。

## 原理

- **输出的十六进制串**：程序打印的是一串 hex 文本（可能用于"identification"之类提示）；`bytes.fromhex()`（或在线 ASCII 转换器）得到 28 个可打印字符。
- **识别简单 XOR**：解码后字符串全为可打印字符，但字母组合无意义 → 常见于单字节/周期轮换 XOR。原文对偶数下标用 0x2D、奇数下标用 0x2C（两个密钥只差 1 位，肉眼上都会落在可打印区间，因此解出来仍是可打印乱码）。
- **为什么可还原**：`c ^ k ^ k = c`；原文脚本对每字节 `chr(ord(tup[i]) ^ (0x2D if i%2==0 else 0x2C))`，即得明文 flag（两个密钥可由已知明文前缀反推，如 `'K'^0x2D`、`'@'^0x2C`）。
- **密钥如何得到**：可先试单字节/双字节周期密钥爆破（按可打印率过滤），或直接观察已知明文前缀反推（`'K'^明文首字符=0x2D`、`'@'^明文次字符=0x2C`，两个密钥即得）。
- **边界**：密钥长度/轮换周期不一定为 2；本文只有输出、没有反汇编细节，密钥来自原文题解。

## 触发条件

- 运行程序得到十六进制串（或直接得到一串可打印乱码）；
- 明文以固定前缀（CTF 常见花括号格式）开头，可用于反推单字节密钥；
- 异或密钥按位置周期轮换（本处周期 2）。

## 利用步骤

1. 运行程序，得到 hex 串（`4b404c4b...5a51`）。
2. hex → ASCII（`bytes.fromhex` 或在线十六进制转换器），得到 28 字节可打印乱码。
3. 用已知明文前缀反推密钥：`ord('K') ^ ord('f') = 0x2D`，`ord('@') ^ ord('l') = 0x2C`，发现两个密钥按奇偶交替。
4. 写脚本按 `i % 2` 选密钥逐字节异或，输出 flag。
5. 若没有已知前缀，写 1~2 字节周期 XOR 爆破脚本，按可打印率过滤。

## PoC

```python
tup = 'K@LKVHr[DXEsLsYI@\AMYIr\EIZQ'      # bytes.fromhex('4b404c4b5648725b445845734c735949405c414d5949725c45495a51')
flag = ''
for i in range(len(tup)):
    if i % 2 == 0:
        flag += chr(ord(tup[i]) ^ 0x2D)
    else:
        flag += chr(ord(tup[i]) ^ 0x2C)
print(flag)     # 输出明文 flag
```

## 变体与关联

- 既有卡对照：[[ctf-reverse-byte-subtract-xor-100]]（减 10 再异或 100）、[[ctf-reverse-base64-strrev-index-xor-three-layer-inverse]]、[[ctf-reverse-base64-custom-table-then-repeating-xor]]（周期密钥 XOR，但先换表 Base64）。
- 变体：密钥轮换周期可为 2/3/4 或“递增/递减密钥”；输出可为 hex/base64；也可用明文前缀反推。
- 边界：本文未给反汇编（只有输出与脚本），密钥与周期以题解为准。

## 检测与防御

- CTF 题型技巧；防御上：简单 XOR 不构成保护，应使用标准密码算法 + 完整性校验。
- 检测（题目分析）：输出转为可打印串后按周期试 XOR；固定明文前缀可立即反推首字节密钥。
