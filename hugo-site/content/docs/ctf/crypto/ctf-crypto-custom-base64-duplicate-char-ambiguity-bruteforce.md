---
id: ctf-crypto-custom-base64-duplicate-char-ambiguity-bruteforce
title: 自定义 Base64 字母表含重复字符：密文字符多义，按 4 字符块枚举候选索引并用字符集过滤还原
type: scenario
domain: ctf
path: ctf/crypto
technique: base64-duplicate-alphabet-char-ambiguity-bruteforce
tags:
- ctf
- crypto
- base64
- custom-alphabet
- encoding
- bruteforce
- ambiguity
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1139
  verified_at: '2026-12-13T09:20:23+08:00'
  notes: 已对照原文与解码终端截图核对：字母表 5 个加号（索引 16-20）、s.index 映射到 Q 后按 4 字符块枚举 QRSTU、字符集过滤的思路与原文脚本一致；用原文代码中的 m 串实测还原出 {78ada113e709fdf12a5aa4aa5dd62e33}，合成 PoC 亦跑通；已修正"8 字节前缀"笔误为 6 字节=2 整块=8 个密文字符。
url: /docs/ctf/crypto/ctf-crypto-custom-base64-duplicate-char-ambiguity-bruteforce/
draft: false
kb_aliases:
- 编码表重复字符
- 多义 base64 字符
- 自定义 base64 歧义枚举
- 分块爆破解码
- s.index 重映射解码
- 加号对应多个索引
---

## 一句话结论

当题目自实现的 Base64 使用一张 64 字符表、但表内存在重复字符（例如 `+` 占了 5 个索引）时，编码是多义的：密文里的该字符可能来自 5 个不同的 6-bit 值。按标准 Base64 的 4 字符一块分块，枚举每块中歧义字符的每个候选索引，映射回标准字母表解码，再用预期字符集（或已知前缀对齐）过滤，即可还原明文。

## 原理

- 编码过程：每 3 字节拼成 24 bit，按 6 bit 切成 4 个 0~63 的值 `v`，输出 `s[v]`，`s` 为自定义 64 字符表；不足 3 字节时补零并输出 `=`。
- 多义性来源：若 `s` 中存在重复字符（如 `s[16..20]` 全为 `+`），则"值 → 字符"不是单射，反过来"密文字符 → 值"就有多个原像，标准 `b64decode` 的换表逆映射无法唯一确定。
- 为什么可以分块枚举：Base64 每 4 个字符独立对应 3 字节，块与块之间无状态依赖；每块至多 `5^4` 量级的组合，整串组合爆炸但逐块枚举完全可行。
- 为什么能过滤：错误候选解码出的字节通常落在非预期字符集（非 hex、非 `{}`、非可打印），而正确候选落在 flag 字符集/格式内；已知前缀（如 6 字节恰好对齐 2 个整块 = 8 个密文字符）还能直接跳过，减少搜索。

## 触发条件

- 拿到编码脚本或编码表，表长 64 但字符有重复。
- 密文以 `=` 结尾、长度 4 的倍数，提示是 Base64 变体（并非所有自定义表都有重复，需先做去重检查）。
- 明文有可约束的字符集或已知前缀/后缀，用于消歧。

## 利用步骤

1. 对编码表做去重检查，统计每个字符对应的全部索引；如 `+` → `[16,17,18,19,20]`。
2. 用"首次出现"把密文经 `s.index(ch)` 映射到标准字母表 `A-Za-z0-9+/`，得到一个含占位字符（如 `Q`，即 `h[16]`）的候选 Base64 串。
3. 若已知前缀与块边界对齐（6 字节 = 2 个整块 = 前 8 个密文字符），先跳过这些块。
4. 对剩余每个 4 字符块，枚举占位字符的全部候选替换，逐个 `b64decode`，保留解码字节全部落在预期字符集内的结果。
5. 拼接各块结果得到明文；若某块仍有多个合法候选，靠更长已知串或格式校验继续消歧。

## PoC

最小验证（合成参数，已本地跑通）：把标准表 16~20 位替换为 `+`，编码 `b'PREFX123{dead-beef}'` 得到 `+FJF+lgxMjN7ZGVhZC1iZWVmf+==`，跳过前 8 个字符（即已知 6 字节前缀 `PREFX1`，2 个整块）后按块枚举 + 字符集过滤，还原出 `23{dead-beef}`。

```python
from base64 import b64decode
from itertools import product

std = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
s = list(std)
for i in range(16, 21):
    s[i] = '+'
s = ''.join(s)
allowed = set(b'0123456789abcdef-_{}')      # 预期明文字符集
c = '+FJF+lgxMjN7ZGVhZC1iZWVmf+=='          # 编码结果（密文）

body = c[8:]                                # 已知 6 字节前缀 PREFX1，按 2 块对齐跳过

def cands(ch):
    return [None] if ch == '=' else [i for i, x in enumerate(s) if x == ch]

out = b''
for i in range(0, len(body), 4):
    block = body[i:i+4]
    for combo in product(*[cands(ch) for ch in block]):
        t = ''.join('=' if v is None else std[v] for v in combo)
        try:
            d = b64decode(t)
        except Exception:
            continue
        if all(v in allowed for v in d):
            out += d
            break
print(out)                                  # b'23{dead-beef}'
```

## 变体与关联

- 与"Base64 大小写被篡改后 2^n 枚举解码"是同一思想：字符多义 → 枚举 + 过滤；区别在于歧义来自字母表重复而非大小写改动。
- 有编码 oracle 但拿不到字母表时，改用探测法恢复映射（`AA+X` 反推索引表）。
- 歧义字符也可能是 `l/1`、`0/O` 等人为混淆，本质都是查表不唯一。

## 检测与防御

- 自定义编码表必须保证 64 个字符互不相同（单射）；实现后用往返测试覆盖全部 256 字节输入。
- 审题/解题时先对给定字母表做 `len(set(s)) == 64` 检查，不为 64 即可判定存在多义，按块枚举。
- 编码不应承载"可行性唯一"的安全假设；对解码结果要校验格式。
