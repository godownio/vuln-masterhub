---
id: ctf-crypto-rsa-small-key-meet-in-middle-split-powers
title: RSA 小空间明文 meet-in-the-middle：36 位合数 KEY 拆两段，预计算 A^e 表用 ck·(B^e)⁻¹ 查表
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-small-message-mitm-split-range
tags:
- ctf
- crypto
- rsa
- meet-in-the-middle
- brute-force
- composite-key
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1060
  verified_at: '2026-12-11T03:03:58+08:00'
  notes: 已对照原文通读并实测MITM：KEY=62495925932，36位且pow校验通过，拆分为A=103004与B=606733；修正原卡示例18位因子与2^18复杂度的不准确表述为实际数值与2^20量级
url: /docs/crypto/rsa/ctf-crypto-rsa-small-key-meet-in-middle-split-powers/
draft: false
kb_aliases:
- MIMT_RSA
- RSA 中间相遇
- 小明文爆破
- A^e B^e 查表
- KEY^e mod n 分解
---

## 一句话结论

题目给出 `ck = KEY^e mod n`，KEY 只有约 36 位且是合数（flag 为 md5(KEY)）时，不必枚举 2^36 个明文：把 KEY 拆成 `A·B`，在 A∈[2^16,2^18)、B∈[2^18,2^20) 两段分别枚举，预计算 `A^e` 查表，再对每个 B 计算 `ck·(B^e)⁻¹ mod n` 查表命中 A，即得 KEY=A·B，复杂度从 2^36 降为约 2^20 次模幂（预计算 2^18 + 枚举 2^20）。

## 原理

- RSA 乘法同态：`(A·B)^e ≡ A^e·B^e (mod n)`。已知 `ck ≡ KEY^e`，若把 KEY 分解为 A·B，则 `A^e ≡ ck·(B^e)⁻¹ (mod n)`。
- 36 位合数必有一个因子 ≤ 2^18（否则乘积 > 2^36）：一段枚举 A 取 17~18 位，另一段 B 覆盖 19~20 位；合计约 2^18 次预计算 + 2^20 次枚举模幂（实测 gmpy2 约 30 秒）。
- 期望的 A、B 存在性：原题实际 KEY=2²·11·2341·606733，MITM 拆分取 A=103004（17 位，=2²·11·2341）与 B=606733（20 位素因子），两段范围均可覆盖；若因子分布不同，按实际位宽调整区间并两侧对称枚举。
- 单向预处理 + 一次查表是标准 meet-in-the-middle：空间换时间，内存约 2^18 个 `(A^e, A)` 对。

## 触发条件

- 明文空间很小（约 2^30~2^40），且题目明示或可推断其为合数（如 `not isPrime(KEY)` 断言）。
- n 足够大（无法分解）、e 公开；能计算模逆。
- 能承受 2^18~2^19 次快速模幂（Python 分钟级）。

## 利用步骤

1. 预计算：对 A∈[2^16, 2^18) 计算 `pow(A, e, n)`，存入 `{A^e: A}` 字典。
2. 枚举 B∈[2^18, 2^20)：计算 `target = ck * inv(pow(B, e, n), n) % n`。
3. `target` 命中字典即 `KEY = A * B`；验证 `pow(KEY, e, n) == ck`。
4. 按题目要求组装 flag（示例为 `flag{...}`）。

## PoC

```python
from Crypto.Util.number import inverse
from hashlib import md5

table = {}
for A in range(2**16, 2**18):
    table[pow(A, e, n)] = A

for B in range(2**18, 2**20):
    target = ck * inverse(pow(B, e, n), n) % n
    if target in table:
        KEY = table[target] * B
        assert pow(KEY, e, n) == ck
        print(b'flag{...}')
        break
```

## 变体与关联

- 变体：KEY 若是素数，则无小因子可拆；此时只能线性爆破（空间小到可接受时）或利用其他泄露。
- 变体：明文可拆成三因子时用多层查表；指数型子群结构（如 KEY=A^k）可先查 A。
- 变体：对 `c = m^e mod n` 且 m 是电话号码/时间戳等结构化小空间，也可按同样思路分段查表。
- 关联：[[ctf-crypto-sparse-group-fingerprint-mitm-xor-path]]（异或路径的 MITM，机制不同）、[[ctf-crypto-rsa-hastad-broadcast-e3-crt]]（小指数多密文 CRT，不涉及枚举）。
- 差异：本卡利用“合数明文因子拆分 + RSA 乘法同态”做查表，而不是利用指数或模数结构。

## 检测与防御

- 现实 RSA 必须使用随机填充（OAEP），使明文空间不可枚举；即使是短消息也不要直接裸加密。
- 密钥/口令派生用 KDF + 盐，避免 36 位可枚举口令直接进入模幂。
- CTF 出题侧：小空间明文题常以 MITM 为预期解，注意密钥位宽与因子分布。
