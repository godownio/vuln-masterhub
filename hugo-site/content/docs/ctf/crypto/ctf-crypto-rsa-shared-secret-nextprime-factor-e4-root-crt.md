---
id: ctf-crypto-rsa-shared-secret-nextprime-factor-e4-root-crt
title: 共享秘密派生 next_prime 模数因子 + e=4 模素因子开四次方根 CRT 恢复明文
type: scenario
domain: ctf
path: ctf/crypto
technique: rsa-nextprime-factor-from-shared-secret-e4-modular-roots-crt
tags:
- ctf
- crypto
- rsa
- next-prime
- factor-leak
- small-exponent
- non-coprime
- nth-root
- crt
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1125
  verified_at: '2026-12-13T06:35:46+08:00'
  notes: 已对照原文核对；独立复算 nextprime(secret)=p 且整除 n2，p 与 q 均模4余3各2根，CRT 组合得到原文明文
url: /docs/ctf/crypto/ctf-crypto-rsa-shared-secret-nextprime-factor-e4-root-crt/
draft: false
kb_aliases:
- next_prime 因子
- 共享秘密派生素数
- e=4 开四次方根
- 模素因子求根
- 多根 CRT 过滤
---

## 一句话结论

RSA 模数的一个素数因子由可恢复的共享秘密确定性派生（`p = next_prime(secret)`），攻击者恢复共享秘密后无需分解即可算出 `p`；又因 `e=4` 与 `φ(n)` 不互素，直接求私钥不可行，需分别在 `GF(p)`、`GF(q)` 上求 `x^4 = c` 的全部根，对所有根做 CRT 组合，再按已知的 flag 前缀/可打印格式筛选出真实明文。

## 原理

- **因子派生可计算**：`n = next_prime(secret) * getPrime(...)`。`next_prime` 是公开确定性函数，恢复 `secret`（例如从协议推导）后攻击者本地算出 `p`，验证 `n % p == 0` 即分解 `n`，不需要大整数分解。
- **e 与 φ 不互素**：`e=4`，若素数 `p ≡ 1 或 3 (mod 4)`，`gcd(4, p-1)` 为 4 或 2，`d = e^{-1} mod φ(n)` 不存在。加密映射 `m -> m^4` 不是单射：模每个素数有 `gcd(4, p-1)` 个根（可解时），明文不是唯一恢复。
- **分域求根 + CRT**：对 `c mod p`、`c mod q` 分别求 `x^4 = c` 的全部根（Sage 多项式 `roots()` 或 `nthroot_mod(..., all_roots=True)`），每个根是一个"部分明文"；真实 `m` 必在 `roots(p) × roots(q)` 的 CRT 组合中，通常只有 2×2 或 4×4 组，逐组转字节按 flag 格式筛选即可。
- **为什么能筛选**：错误组合对应"混合根"，字节串通常不可打印或不符合题面前缀；真实明文有可验证的固定格式。若明文小于两个素数，某一路根直接等于明文本身。
- **实例特征**：`p、q` 均为 `≡ 3 (mod 4)` 的素数，`gcd(4, p-1)=gcd(4, q-1)=2`，每个素数各 2 个根，共 4 组 CRT 组合，其中一组即明文；已对该组数据独立复算通过。

## 触发条件

- 已知 `n、e、c`，且至少一个素数因子可由攻击者已知/可恢复的值通过确定性函数（`next_prime`、hash、计数器等）算出。
- `e` 与 `p-1` 或 `q-1` 不互素（如 `e=4`），不能直接求 `d`。
- 明文有已知格式（flag 前缀、可打印 ASCII）或可验证结构，用于多根筛选。
- `e` 与根数乘积很小（`e` 小、`gcd` 小），CRT 枚举可行。

## 利用步骤

1. 从协议漏洞恢复共享秘密 `secret`。
2. 计算 `p = next_prime(secret)`，令 `q = n // p`；验证 `p*q == n` 且 `q` 为素数。
3. 分别在 `mod p`、`mod q` 上求 `x^e - c = 0` 的全部根（Sage `PolynomialRing` + `.roots()`；或 `sympy.ntheory.residue_ntheory.nthroot_mod(c, e, p, all_roots=True)`）。
4. 对根集合做笛卡尔积，每组用 CRT 合成 `m mod n`，`long_to_bytes` 后按题面 flag 前缀/可打印性/结束符筛选。
5. 命中后输出明文；若过滤条件不唯一，用更多密文或已知结构二次确认。

## PoC

```python
from itertools import product
from sympy import nextprime, isprime
from sympy.ntheory.residue_ntheory import nthroot_mod
from Crypto.Util.number import long_to_bytes

n, e, c, secret = ..., 4, ..., ...   # 已恢复的共享秘密

p = int(nextprime(secret))
assert n % p == 0
q = n // p
assert isprime(q)

rp = nthroot_mod(c, e, p, all_roots=True)   # e=4 时通常 2 或 4 个根
rq = nthroot_mod(c, e, q, all_roots=True)

def crt(a1, m1, a2, m2):
    return (a1 + m1 * ((a2 - a1) * pow(m1, -1, m2) % m2)) % (m1 * m2)

for xp, xq in product(rp, rq):
    m = crt(int(xp), p, int(xq), q)
    pt = long_to_bytes(int(m))
    if pt.startswith(b"flag{") or (pt.isascii() and b"{" in pt and pt.endswith(b"}")):
        print(pt)
```

## 变体与关联

- **e=2（Rabin）**：每素数 2 个根，同样的"分域求根 + CRT + 格式筛选"框架，见 [[ctf-crypto-rsa-cubic-roots-prime-factors-rabin-crt]]。
- **因子由其他可计算结构给出**：多项式根、`floor-sum + next_prime` 等，见 [[crypto-rsa-floor-sum-modulus-euclidean-like-franklin-reiter]]。
- **e 与 φ 不互素但因子未知**：先把 `e/t` 求逆得到 `m^t` 再开整数根，见 [[crypto-rsa-e-not-coprime-phi-reduced-inverse-root]]；本卡是"因子已知"的另一支。
- **e 与 φ 互素且因子已知**：直接 `d = inverse(e, (p-1)*(q-1))` 解密，无需开方。
- **边界**：若 `x^e = c` 在某素数下无解，说明数据/假设有误；若根数过多或 `e` 较大，CRT 枚举爆炸，需要更多筛选信息或专用求根算法（AMM）。

## 检测与防御

- 素数因子绝不能用对端可恢复/可预测的值经 `next_prime`、hash 等确定性函数派生；必须使用 CSPRNG 生成。
- 密钥生成需校验 `gcd(e, φ(n)) == 1`，标准库会拒绝 `e=4` 这类参数；不要自研密钥生成。
- 共享秘密只应用于已认证的 KDF，避免直接参与模数生成。
- 检测：模数与协议中间值存在 `next_prime` 关系、`e` 为偶数或与 `p-1` 有公因子、密文在多个根下均可解，都是明显信号。
