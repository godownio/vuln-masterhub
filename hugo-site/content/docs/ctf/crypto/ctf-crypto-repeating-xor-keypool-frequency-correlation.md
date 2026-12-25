---
id: ctf-crypto-repeating-xor-keypool-frequency-correlation
title: 周期 XOR 流密码（flag 作循环密钥 + 固定盐）：按密钥长度枚举 × 可打印字符集剪枝，英文频率相关性逐位恢复密钥
type: scenario
domain: ctf
path: ctf/crypto
technique: repeating-xor-keypool-charset-prune-frequency-correlation
tags:
- ctf
- crypto
- xor
- repeating-key
- known-plaintext
- frequency-analysis
- key-recovery
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1288
  verified_at: '2026-12-15T05:26:51+08:00'
  notes: 已对照原文 exp 核对：字符集剪枝与英文字频相关性恢复流程一致；salt 长度由 13 修正为 14 字节；未本机执行 exp。
url: /docs/ctf/crypto/ctf-crypto-repeating-xor-keypool-frequency-correlation/
draft: false
kb_aliases:
- 周期异或破解
- repeating XOR 密钥恢复
- 密钥池剪枝
- 字频相关性选密钥字节
- 已知明文字符集约束
---

## 一句话结论

密文为 `hex(plain[i] ^ key[i % len(key)] ^ salt[i % len(salt)])`，其中 key 是 flag 内容（长度未知 <38）、salt 是固定串时，先异或掉 salt 得到纯周期 XOR；对每个候选密钥长度 step（1..37）逐位枚举 key 字节并只保留让该列所有密文字节异或后都落在“可打印明文字符集”内的候选（某列无候选即淘汰该长度），再对剩余长度用英文字母频率与普通英文相关性为每一列选最可能的 key 字节，即可恢复 key 与明文。

## 原理

- **加密结构**：`cipher[i] = plain[i] ^ key[i % m] ^ salt[i % s]`（按字符/字节循环）。salt 原文给出的是一个固定 14 字节常数串（这里不照抄），先逐字节异或掉，得到只剩周期 key 的密文 `c[i] = plain[i] ^ key[i % m]`，即“字节版维吉尼亚密码”。
- **密钥长度枚举 + 字符集剪枝**：对候选长度 step，把密文按位置 mod step 分列；若明文是可打印 ASCII（32..126），则对某列每个候选 key 字节 k，要求列中所有密文字节 c 都满足 `c ^ k` 在可打印集合里。某一列一个候选都没有 → 该 step 不可能，直接丢掉。这一步把绝大多数错误长度剪掉。
- **字频相关性**：对通过的 step，每列枚举全部可能 key 字节，统计对应的明文字符频次，用英文单字母频率表（e 12.702%、t 9.056% ...）算相关系数 `Σ freq(ch)·count(ch)/total`，取相关性最大的字节为该列 key。
- **拼接解密**：key 由所有列的最佳字节组成，逐字节 XOR 得明文；原文最终解出形如 `W3lc0m3tOjo1nu55un1ojOt3m0cl3W` 的结果并修正个别字符得到 flag。
- **为什么成立**：密钥重复 + 明文字符集/语言统计特性跨列泄漏；剪枝+频率两步能在不爆破 256^m 的情况下线性求 key。

## 触发条件

- 加密为周期 XOR（含或不含固定 salt / 固定串）。
- 密钥长度有上界（原文 `len(key)<38`），且密钥空间可按列独立恢复。
- 已知明文字符集（可打印 ASCII/英文）或明文语言统计（英文文本）。
- 有足够长的密文（原文 plain 为长诗）。

## 利用步骤

1. 逐字节异或掉已知 salt（`c ^ ord(salt[i % len])`），得到周期 XOR 密文数值列表。
2. 对 step in 1..37：对每列 pos，求候选 key 字节集合 `k ∈ 0..255` 使列内所有 `c ^ k` 都是可打印字符；任一列为空则淘汰。
3. 对存活长度，`getFrequency` 统计每列每个候选字节对应的明文字频，`calCorrelation` 与英文频率表算相关性，取最大者。
4. 用 key 周期 XOR 解密，打印所有长度候选，人工/词法挑出可读明文。
5. 修正个别错字（原文输出 `Wvlc...q0cl3W` 等修正后得 flag）。

## PoC

```python
from itertools import cycle
def get_cipher(c, salt):
    arr = [int(c[i:i+2], 16) for i in range(0, len(c), 2)]
    si = cycle(salt)
    return [ci ^ ord(next(si)) for ci in arr]

def key_pool(cipher, step_set, plain_set, key_set):
    pool = {}
    for step in step_set:
        cols = []
        for pos in range(step):
            cand = [k for k in key_set
                    if all((c ^ k) in plain_set for c in cipher[pos::step])]
            if not cand:
                break
            cols.append(cand)
        else:
            pool[step] = cols
    return pool
# 每个 step 用英文频率表对每列选相关性最高的 key 字节，再周期 XOR 解密
```

原文 exp（`getKeyPool` / `calCorrelation` / `analyseFrequency` / `getFrequency` / `vigenereDecrypt`）完整同构；plain 字符集 `range(32,127)`，key 字节 `range(256)`，长度 `range(38)`；输出可读明文后按 flag 格式取 key。

## 变体与关联

- 变体：密文更短时字符集剪枝可能留多个候选，可用词法/flag 格式前缀（如 `flag{`）或 n-gram 打分进一步筛。
- 变体：密钥长度未知时也可用汉明距离/重合指数先估长度再剪枝。
- 关联：[[ctf-crypto-short-salt-repeating-xor-hmac-trunc4-verify]]（短盐循环 XOR 恢复盐）、[[ctf-crypto-lfsr-known-plaintext-state-recovery]]（另一种流密码线性恢复）。

## 检测与防御

- 密码学视角：重复使用同一密钥的流密码（OTP 复用/周期密钥）本就是设计缺陷，应使用 CSPRNG + 唯一次数的 nonce/key。
- CTF 出题防护：不要用短周期密钥或可猜明文集的周期 XOR；加非线性/状态轮换。
