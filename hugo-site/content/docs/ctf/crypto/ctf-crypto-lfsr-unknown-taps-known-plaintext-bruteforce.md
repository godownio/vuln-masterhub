---
id: ctf-crypto-lfsr-unknown-taps-known-plaintext-bruteforce
title: LFSR 流密码未知反馈系数恢复：已知前缀 flag{ 反推 40 位密钥，枚举 2^5 个 0/1 抽头系数向量（a=[1,0,0,1,0]）后解全密文
type: scenario
domain: ctf
path: ctf/crypto
technique: lfsr-unknown-taps-known-plaintext-bruteforce
tags:
- ctf
- crypto
- lfsr
- stream-cipher
- known-plaintext
- bruteforce
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1301
  verified_at: '2026-12-15T10:59:59+08:00'
  notes: 已对照原文核对；init=[1,0,0,1,1,0,1,0,0,1]、递推式、a=[1,0,0,1,0]、40 位前缀均与原文脚本一致；dedup 最高 related/likely_duplicate 为 ctf-crypto-lfsr-known-plaintext-state-recovery(0.9263，结构已知解初态)，本卡为初态已知枚举未知系数，未知对象与解法不同，理由成立；非组件类无版本字段。
url: /docs/ctf/crypto/ctf-crypto-lfsr-unknown-taps-known-plaintext-bruteforce/
draft: false
kb_aliases:
- LFSR 系数爆破
- 反馈系数枚举
- init 5 位抽头
- 已知明文 flag{ 恢复密钥
- 川流不息
---

## 一句话结论

加密脚本为 5 抽头线性递推流密码：`mid = ⊕ result[index+i] * a[i]`（a 为 5 个未知 0/1 系数），密钥 `key = stream([1,0,0,1,1,0,1,0,0,1], len(plain))` 与明文逐位 XOR；由于 flag 固定以 `flag{` 开头，明文前 40 位 xor 密文前 40 位得到 40 位密钥，枚举 a∈{0,1}^5（32 种）匹配该前缀即可恢复 a=[1,0,0,1,0]，再生成完整密钥解出明文。

## 原理

- 密文 `cipher[i] = plain[i] ^ key[i]`；已知明文前缀 `flag{`（5 字符 = 40 比特）⇒ 密钥前 40 位 `key[i] = plain[i] ^ cipher[i]`。
- 密钥由线性递推生成：初态 `init = [1,0,0,1,1,0,1,0,0,1]` 给出前 5 位，之后每项为前 5 项分别乘系数 a[i] 的异或（乘 0/1 等价于选中/不选该抽头）。
- 系数只有 2^5=32 种，枚举每一种生成长度 40 的序列与已知密钥前缀比对即可唯一确定 a；恢复 a 后用同一 `stream()` 生成整段密钥与密文异或，每 8 位转字符得 flag。
- 为什么能爆破：抽头空间极小（5 位）且 LFSR 输出对系数是线性的，已知明文提供 40 位约束（远超 5 位未知量）。

## 触发条件

- 给到加密脚本（流密码/LFSR 形式，系数未知或被 import 隐藏）与密文。
- 明文有已知前缀（如 flag{）或已知格式。
- 抽头系数位宽/数量小（可枚举）。

## 利用步骤

1. 由已知明文前缀 `flag{` 的二进制（每字符 8 位）与密文前 40 位异或，得 key 前 40 位。
2. 枚举 `a = itertools.product([0,1], repeat=5)`，对每个候选生成 stream，与 key 前缀比较，唯一匹配者即 `a=[1,0,0,1,0]`。
3. 用该 a 生成 `len(cipher)` 的完整 key，与密文异或得 plain 位串。
4. 每 8 位 `chr(int(...))` → flag。

## PoC

```python
def stream(init, size, a):
    result = init[:5]
    for index in range(size - 5):
        mid = (result[index]*a[0]) ^ (result[index+1]*a[1]) ^ (result[index+2]*a[2]) \
            ^ (result[index+3]*a[3]) ^ (result[index+4]*a[4])
        result.append(mid)
    return result

cipher = "111111000010111..."   # 密文比特串
init = [1,0,0,1,1,0,1,0,0,1]
known = "flag{"
prefix = "".join(bin(ord(c))[2:].rjust(8, "0") for c in known)      # 40 位明文
key40 = "".join(str(int(prefix[i]) ^ int(cipher[i])) for i in range(40))

from itertools import product
a = None
for cand in product([0,1], repeat=5):
    if stream(init, 40, cand) == [int(x) for x in key40]:
        a = list(cand); break
print(a)   # [1, 0, 0, 1, 0]

key = stream(init, len(cipher), a)
flag = "".join(chr(int("".join(str(int(cipher[i]) ^ key[i]) for i in range(i0, i0+8)), 2))
               for i0 in range(0, len(cipher), 8))
print(flag)
```

## 变体与关联

- 变体：系数不止 0/1（模 m 或整数乘法）时改解线性方程/GF(2) 高斯消元；已知明文不够长可用 BM 算法或对 2^k 全枚举。
- 关联：[[ctf-crypto-lfsr-known-plaintext-state-recovery]]（已知明文建 GF(2) 方程组解初始状态）、[[ctf-crypto-lfsr-mask-recovery-output-state]]（抽头 mask 恢复）、[[ctf-crypto-lfsr-known-mask-output-state-backsubstitution]]。
- 边界：初态也未知且系数空间大时不能直接枚举，要转线性/BM 求解。

## 检测与防御

- （CTF 型）看到小初态 + 短抽头 + 已知前缀，优先暴力枚举系数。
- 实际密码学：LFSR 线性可预测，不能单独作流密码；用带非线性组件的现代流密码（AES-CTR/ChaCha20）。
