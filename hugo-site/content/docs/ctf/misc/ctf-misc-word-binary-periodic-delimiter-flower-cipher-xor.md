---
id: ctf-misc-word-binary-periodic-delimiter-flower-cipher-xor
title: 三词替换的周期分隔比特编码：每 9 词取 8 数据位（词→0/1）得比特流，与花朵加密解出的比特流逐位 XOR 还原 ASCII
type: scenario
domain: ctf
path: ctf/misc
technique: word-binary-periodic-delimiter-flower-cipher-xor
tags:
- ctf
- misc
- encoding
- binary
- xor
- delimiter
- flower-cipher
cve: []
severity: low
confidence: medium
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/ctf/misc/ctf-misc-word-binary-periodic-delimiter-flower-cipher-xor/
draft: false
kb_aliases:
- 三词编码 比特流
- 周期分隔词 8+1
- 花朵加密 异或
- 词替换二进制 异或
- word binary encoding xor
---

## 一句话结论

文本文件里只有三种反复出现的词和一堆装饰符号（✻ ✼ 等）：发现"分隔词"每 9 个词出现一次（8 个数据词 + 1 个分隔词）→ 数据词二值映射为 0/1 得到比特流；符号部分（✻/✼ 组成的花纹）是"花朵加密"，用工具解出另一段 01 比特流；两段比特流逐位 XOR 后按 8 位一组转 ASCII 即得 flag。

## 原理

- 分隔词周期性出现说明作者把明文按 8 位分块并在块尾放分隔符：8 bit 数据 + 1 个分隔词 = 9 词/块。
- 三种词里两种是数据（如 牛来→0、奶龙→1）、一种是分隔（如 肥嘟嘟）：分隔词位置固定（第 9、18、…个），剩下两词做二值映射；0/1 对应可两种都试，看哪种（或 XOR 后）出可读 ASCII。
- 第二路"花朵加密"（由 ✻ ✼ 这类花纹字符组成的密文）是公开的编码方式，用现成工具（如随波逐流"一键解码"）即可得到 01 串。
- 两路单独按 8 bit 转 ASCII 都不对，是因为二者是异或关系：`bit_i = data_i XOR key_i`；异或后按 8 bit 分组 `chr(int(..., 2))` 得明文。
- 为什么想到 XOR：两段等长（或近似等长）的 0/1 串且各自解不出文本；CTF 中两段等长比特流最常见的组合就是异或。文件末尾孤立的 `=` 提示可能存在填充/对齐位。

## 触发条件

- 文本里只有少数几种词反复出现，词间夹着装饰符号（✻ ✼ 等），末尾可能跟一个 `=`。
- 数据词有周期：每 8 个数据词后跟一个固定分隔词（9 词一块）。
- 另有一段由特殊符号/花纹组成的密文，可识别为"花朵加密"等公开编码。

## 利用步骤

1. 统计词频与位置：确认分隔词每 9 个词出现一次 → 每 9 词 = 8 数据位 + 1 分隔。
2. 用正则提取词序列（`re.findall("牛来|奶龙|肥嘟嘟", text)`），去掉分隔词，把数据词映射成 0/1（如 牛来→0、奶龙→1）拼成 data 比特串。
3. 提取符号部分（✻/✼ 等），用工具解出 key 比特串（花朵加密 → 01）。
4. 逐位异或：`bits = "".join(str(int(a) ^ int(b)) for a, b in zip(data, key))`。
5. 每 8 位 `chr(int(bits[i:i+8], 2))` 转 ASCII 得 flag；若首段乱码可试 0/1 互换、去掉末尾 `=` 对应的填充位、或调整分组起点。

## PoC

```python
import re

s = open("cipher.txt", encoding="utf-8").read()
words = re.findall("牛来|奶龙|肥嘟嘟", s)
data = ""
for w in words:
    if w == "肥嘟嘟":      # 分隔词，跳过
        continue
    data += "0" if w == "牛来" else "1"

key = "<花朵加密用工具解出的 01 串>"
bits = "".join(str(int(a) ^ int(b)) for a, b in zip(data, key))
print("".join(chr(int(bits[i:i + 8], 2)) for i in range(0, len(bits), 8)))
```

## 变体与关联

- 变体：分隔词在块首；数据词 3 种以上（base-N 编码）；第二路换成与佛论禅 / 社会主义核心价值观编码 / emoji 等公开编码；异或后改用 7 bit 或 base64 解码。
- 关联：[[ctf-misc-kangxi-radical-substitution-binary-quwei-code]]（同为"字/词→0/1 比特流"的文本隐写）、[[ctf-misc-ad1-file-mtime-minute-parity-binary-encrypto]]（两值映射 0/1）。
- 边界：若两路比特流长度不同，需确认是否按块对齐（8 bit 分组）后再 XOR；原文按 `zip` 取短；单路直接解 ASCII 失败不代表分组错，先试 XOR。

## 检测与防御

- 这类题不涉及系统安全。作为出题/识别角度：词表替换 + 周期分隔是可自动识别的文本隐写——正则提取词、检查周期性、试二值映射与常见编码解码。
- 数据安全角度：不要把真实敏感信息藏在这种无密钥的简单编码里，可被自动解码。
