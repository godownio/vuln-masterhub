---
id: crypto-classical-playfair-25-char-key-square-pycipher
title: Playfair 密码：25 字符附件即 5×5 密钥方阵，pycipher Playfair(key).decipher(密文) 或等价实现直接还原
type: scenario
domain: crypto
path: crypto/classical
technique: playfair-known-key-square-pycipher-decrypt
tags:
- crypto
- classical
- playfair
- cipher
- digraph
- pycipher
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1429
  verified_at: '2026-12-20T14:57:47+08:00'
  notes: 已对照原文核对：25 字符密钥方阵与 pycipher Playfair(key).decipher(ct) 用法跟原文截图一致，纯 Python 实现复算通过；未安装执行 pycipher
url: /docs/crypto/classical/crypto-classical-playfair-25-char-key-square-pycipher/
draft: false
kb_aliases:
- Playfair 密码
- 普莱费尔密码
- Playfair 方阵
- 25 字符密钥表
- pycipher Playfair
---

## 一句话结论

当题目给出一个 25 个互异字母的字符串（即 5×5 Playfair 方阵按行展开）和一段偶数长度的密文时，这就是 Playfair 密码：把 25 字符当作密钥方阵（I/J 合并，缺 J），按“同行左移、同列上移、异行异列取矩形对角”的双字母规则逐组解密；用 pycipher 的 `Playfair(key).decipher(ct)` 一步即可得到 18 位大写明文。

## 原理

- Playfair 是双字母（digraph）替换古典密码：字母表（通常把 I/J 合并，共 25 个字母）填入 5×5 方阵，明文按两个字母一组查方阵替换。
- 密钥方阵构造：由密钥串去重后按行填入方阵，剩余字母按字母表顺序补齐。本题附件恰好是 25 个互异字母，本身就是完整方阵（按行展开），可直接作为 key 使用。
- 解密规则（与加密相反）：
  - 同一行：两个字母各自向左取一个（循环到行尾）；
  - 同一列：各自向上取一个（循环到列尾）；
  - 不同行也不同列：各自取本行中“另一字母所在列”的角字母（矩形对角交换）。
- 识别点：25 个互异字母的串（缺 J）+ 另一段偶数长度字母密文；密文因双字母成对替换而单字母频率被抹平。

## 触发条件

- 题目给出一段 25 个字母的串（作为 5×5 密钥表）和另一段长度为偶数的密文串；
- 密文字母数为偶数（Playfair 必须成对处理）；
- 字母表缺 J（I/J 合并）或题面提示“公平/规则/方阵”等词组。

## 利用步骤

1. 识别：附件长度 25 且字母互异 → 5×5 密钥方阵（按行展开）；另一串偶数长度的文本为密文。
2. 使用 pycipher：`pip install pycipher`，`Playfair(key).decipher(ct)` 直接得到明文。
3. 或使用在线 Playfair 工具（keysquare 填 25 字母串，密文填 decrypt），或按本卡 PoC 的纯 Python 实现。
4. 按题目要求（示例为大写）提交。

## PoC

```python
# pip install pycipher
from pycipher import Playfair
key = 'ZKLIPOAGSUMDWFHCBVTRYENXQ'   # 25 个互异字母 = 5×5 方阵按行展开
ct  = 'FMGKYBXTSFBNCQDSPT'          # 18 位密文 = 9 个双字母组
print(Playfair(key).decipher(ct))   # 18 位大写明文
```

```python
# 不依赖第三方库的等价解密实现（已复算验证）
key, ct = 'ZKLIPOAGSUMDWFHCBVTRYENXQ', 'FMGKYBXTSFBNCQDSPT'
seen = []
for c in key:
    if c not in seen:
        seen.append(c)
for c in 'ABCDEFGHIKLMNOPQRSTUVWXYZ':      # 字母表去掉 J
    if c not in seen:
        seen.append(c)
sq = [seen[i*5:i*5+5] for i in range(5)]
pos = {c: (r, k) for r, row in enumerate(sq) for k, c in enumerate(row)}
out = []
for i in range(0, len(ct), 2):
    a, b = ct[i], ct[i+1]
    (ra, ca), (rb, cb) = pos[a], pos[b]
    if ra == rb:
        out += [sq[ra][(ca-1) % 5], sq[rb][(cb-1) % 5]]
    elif ca == cb:
        out += [sq[(ra-1) % 5][ca], sq[(rb-1) % 5][cb]]
    else:
        out += [sq[ra][cb], sq[rb][ca]]
print(''.join(out))                          # 18 位大写明文
```

## 变体与关联

- 方阵给法：本题直接给 25 字符；若只给关键词，需先按 Playfair 规则去重后补全字母表生成方阵。
- 关联：[[crypto-classical-hill-cipher-3x3-matrix-inverse-mod26]]（同为方阵/矩阵类古典密码）、[[crypto-classical-monoalphabetic-substitution-frequency-tool]]（单表替换）。
- 边界：Playfair 加密时对同字母对会插入填充字母（常见 X），解密后需按题目约定去掉填充；若密文含 J 或长度为奇数，先核对题目的方阵约定（是否 I/J 合并）。

## 检测与防御

- 识别：25 字母互异串 + 偶数长度字母密文 → 先试 Playfair。
- 实际：Playfair 属古典密码，双字母频率分析即可破解；现代通信不得使用。
