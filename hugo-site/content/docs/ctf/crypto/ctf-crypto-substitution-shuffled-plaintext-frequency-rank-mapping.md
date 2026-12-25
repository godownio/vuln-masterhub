---
id: ctf-crypto-substitution-shuffled-plaintext-frequency-rank-mapping
title: 单表随机替换 + 明文打乱：已知明文字符多重集（打乱版 plain.txt）与 crypted.txt 按字频排序一一配对，代换还原整段明文
type: scenario
domain: ctf
path: ctf/crypto
technique: substitution-shuffled-plaintext-frequency-rank-mapping
tags:
- ctf
- crypto
- substitution-cipher
- frequency-analysis
- known-multiset
- permuted-plaintext
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1442
  verified_at: '2026-12-20T22:27:44+08:00'
  notes: 已对照原文核对：明文随机单表替换写 crypted.txt + 原明文打乱覆盖 plain.txt 的脚本、频数排序配对还原及同频微调的说明与原文一致；无受影响版本（CTF 题），cve=[]。
url: /docs/ctf/crypto/ctf-crypto-substitution-shuffled-plaintext-frequency-rank-mapping/
draft: false
kb_aliases:
- 随机替换+打乱 频数配对
- 打乱明文 单表替换 频数恢复
- 字频排序配对 明文
- plain.txt crypted.txt 频数
- 已知字符多重集 替换还原
---

## 一句话结论

题目脚本把明文字符做随机单表替换写出 `crypted.txt`（`str.maketrans(characters, shuffled)`），又把原明文打乱写出 `plain.txt`（顺序无关、字符集合与频数完全一致）。两份文件字频一一对应：把两文件各字符出现次数排序后同序位配对（cry_chr → plain_chr），再对 `crypted.txt` 逐字符代换即还原明文（同频符号再人工微调）。

## 原理

- 题目代码（Python）：

```python
import random, string
characters = ''.join(map(chr, range(0x20, 0x7f)))
plaintext = open('plain.txt').read()
mapping = list(characters); random.shuffle(mapping); mapping = ''.join(mapping)
T = str.maketrans(characters, mapping)
open('crypted.txt', 'w').write(plaintext.translate(T))   # ① 随机单表替换

plain = list(plaintext); random.shuffle(plain)
open('plain.txt', 'w').write(''.join(plain))              # ② 原明文打乱后覆盖 plain.txt
```

- ① 是字符集 0x20–0x7e 上的随机双射：`crypted = T(plaintext)`（逐字符）。② 把同一份明文打乱，频数分布不变：`count_plain(ch) == count_original(ch)`，而 `count_crypted(T(ch)) == count_original(ch)`。
- 因此把两边字符按出现次数升序排序后，第 i 个密文字符对应的就是第 i 个明文字符：频数相等即配对。若某频数只出现一次，该配对是唯一确定的；多个字符同频时配对有歧义，需要按上下文微调（原文：「个别符号需要微调，因为出现频率相同」）。
- 拿到映射后对 `crypted.txt` 全文逐字符替换即可读明文（本例还原出 LaTeX 讲义文本，从中读出 flag）。

## 触发条件

- 同时给出同一明文的「打乱版」（字符多重集/频数已知）与「单表替换密文」；
- 替换是字符→字符的一一映射（characters 0x20..0x7e 全字符集）；
- 长文统计足够稳定，多数频数不重复。

## 利用步骤

1. 读脚本确认：`crypted.txt` 是单表替换、`plain.txt` 是同一明文的打乱。
2. 统计两个文件每个字符的频数。
3. 按频数排序（升序/降序均可，只要两边一致）同索引配对：`dict[cry_chr] = plain_chr`。
4. 对 `crypted.txt` 逐字符查表替换 → 明文；同频字符处按语意手工校正。

## PoC

```python
from collections import Counter

cry = open('./crypted.txt').read()
pl = open('./plain.txt').read()
c1 = sorted(Counter(cry).items(), key=lambda kv: kv[1])
p1 = sorted(Counter(pl).items(), key=lambda kv: kv[1])
mapping = {c: p for (c, _), (p, _) in zip(c1, p1)}

out = ''.join(mapping.get(ch, ch) for ch in cry)
print(out)
```

（原文是手写两重循环：收集 `(频数, 字符)`、`sorted` 后按序配对再查表，等价。）

## 变体与关联

- [[crypto-classical-monoalphabetic-substitution-frequency-tool]]：只给密文的单表替换（靠词频/词典工具猜）；本卡额外拿到打乱明文，频数可精确对齐。
- 变体：打乱版只给部分、或打乱版本身又被编码（先 hex/base64 解码）；同频字符多时用多字词/上下文约束消歧。
- 边界：字符集被压缩或密文/明文频数不同源（打乱的是另一段文本）时配对失败。

## 检测与防御

- CTF 题手法，不涉及线上漏洞。出题侧若要避免：不要把「同一明文的打乱版」和「单表替换密文」同时给攻击者；或使用长度保持但频次特征被破坏的加密。
