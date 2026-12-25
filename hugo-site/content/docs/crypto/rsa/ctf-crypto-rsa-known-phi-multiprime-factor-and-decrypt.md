---
id: ctf-crypto-rsa-known-phi-multiprime-factor-and-decrypt
title: 已知欧拉函数 φ 的多素数 RSA：φ 直接求 d，或用 φ 的 2 次幂结构随机平方根递归分解 n
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-known-phi-multiprime-factorization
tags:
- ctf
- crypto
- rsa
- phi
- multiprime
- factorization
- gcd
- sage
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1060
  verified_at: '2026-12-11T03:03:53+08:00'
  notes: 已对照原文通读；baby_factor直接phi求d解出原文flag，baby_factor_revenge子集模数pq经数值复核；修正失效wiki链接为crypto-rsa-amm-nth-root-mod-p-unit-roots-crt；无需versions
url: /docs/crypto/rsa/ctf-crypto-rsa-known-phi-multiprime-factor-and-decrypt/
draft: false
kb_aliases:
- 已知 phi 解密
- phi 分解 n
- 多素数 RSA
- Hinek 分解
- factorize_multi_prime
---

## 一句话结论

题目泄露 φ(n) 时：若密文就是模 n 的 `m^e`（n=pqr 多素数也行），直接 `d=e⁻¹ mod φ` 解密；若密文只在子集模数（如 n2=pq）下加密，则先用 φ 随机平方根法递归分解 n=pqr，再枚举因子对 p·q 逐个尝试解密，按 flag 格式筛选。

## 原理

- **已知 φ 直接解密**：`d ≡ e⁻¹ (mod φ)`，与 n 有几个素因子无关；`m = c^d mod n`。只要 c 是模 n 的密文即可一步还原。
- **φ 分解 n**：φ(N) 是乘法群阶，任意与 N 互素的 w 满足 `w^φ ≡ 1 (mod N)`。把 φ 写成 `2^s·t`，计算 `w^{φ/2^i} mod N`：若某个中间值 `sqrt_1` 不等于 ±1，则它是 1 的非平凡平方根，`gcd(sqrt_1-1, N)` 与 `gcd(sqrt_1+1, N)` 给出 N 的非平凡因子。对得到的合数因子递归执行（随机换 w），即可得到全部素因子（Hinek 等多素数 RSA 攻击）。
- **为什么需要分解**：多素数题常把 flag 用子集乘积 n2=p·q 加密（示例中 n=pqr、`c=m^e mod p·q`），拿着 φ(n) 不知道哪两个因子组成 n2，只能先分解再枚举。
- **子集枚举**：得到因子集合后遍历所有 p·q 组合，`d=inverse(e,(p-1)(q-1))`，解出候选后过滤可读明文。

## 触发条件

- φ(n) 随 n、c 一起给出（题目条件泄露）。
- n 可能是三素数或更多素数乘积；密文可能只在部分因子的乘积下加密。
- e 与各子集 φ 互素（否则走开根路线）。

## 利用步骤

1. 若密文模 n：直接 `d=inverse(e, phi)`、`m=pow(c,d,n)` 结束。
2. 否则用 `factorize_multi_prime(n, phi)`：随机 w，沿 `phi // 2^i` 找非平凡平方根，gcd 拆分并递归。
3. 得到全部素因子后枚举因子对 (p,q)，`n2=p*q`，求 `d=inverse(e,(p-1)*(q-1))`，`m=pow(c,d,n2)`。
4. 对每个候选 `long_to_bytes` 过滤 flag 前缀。

## PoC

```python
from math import gcd
from random import randrange
from gmpy2 import is_prime

def factorize_multi_prime(N, phi):
    prime_factors, factors = set(), [N]
    while factors:
        N = factors.pop(0)
        w = randrange(2, N - 1)
        i = 1
        while phi % (2 ** i) == 0:
            r = pow(w, phi // (2 ** i), N)
            if 1 < r < N - 1:
                p = gcd(N, r + 1)
                q = N // p
                for f in (p, q):
                    if f > 1:
                        factors.append(f) if not is_prime(f) else prime_factors.add(f)
                break
            i += 1
    return tuple(prime_factors)

fac = factorize_multi_prime(n, phi)
for p in fac:
    for q in fac:
        if p == q: continue
        d = inverse(e, (p - 1) * (q - 1))
        pt = long_to_bytes(pow(c, d, p * q))
        if b'flag{' in pt:
            print(pt)
```

## 变体与关联

- 变体：两素数时可用闭式 `p,q = (s ± sqrt(s²-4n))/2`，`s=n+1-φ`，无需随机化。
- 变体：φ 只泄露部分位时转向 Coppersmith/部分密钥攻击；hint 为 d 的倍数时用等价私钥我方向。
- 关联：[[crypto-rsa-amm-nth-root-mod-p-unit-roots-crt]]（φ/因子已知但 e 与 φ 不互素时改在模 p/q 下开 e 次根再 CRT 组合）、[[ctf-crypto-rsa-hint-phi-multiple-equivalent-d-composite-q-coppersmith]]（hint 含 φ 倍数/合数 q 的复杂情形）。
- 差异：本卡聚焦“φ 泄露 → 直接解密或分解多素数 n”，不涉及 Coppersmith 与部分位泄露。

## 检测与防御

- φ(n) 与私钥等价，绝不能随公钥材料输出；多素数 RSA 的 φ 更要严格保密。
- 现实系统使用标准 RSA（两素数、大 e、OAEP），并做密钥材料泄露审计。
- CTF 出题侧：多素数 + 子集模数加密时注意 φ 的泄露面。
