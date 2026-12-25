---
id: ctf-crypto-lcg-affine-key-exchange-fixedpoint-discrete-log
title: 仿射 LCG 迭代密钥协商：固定点变换把共享秘密化为 a^n，离散对数恢复迭代次数
type: scenario
domain: ctf
path: ctf/crypto
technique: lcg-affine-key-exchange-fixedpoint-discrete-log
tags:
- ctf
- crypto
- lcg
- key-exchange
- discrete-log
- fixed-point
- affine
- pohlig-hellman
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1125
  verified_at: '2026-12-13T06:35:38+08:00'
  notes: 已对照原文全文与图片核对；独立复算固定点变换 a^k=(A-x0)/(s-x0) 成立且 k=12345，nextprime(secret) 整除 n2；A=B 退化情形与卡内变体说明一致
url: /docs/ctf/crypto/ctf-crypto-lcg-affine-key-exchange-fixedpoint-discrete-log/
draft: false
kb_aliases:
- LCG 密钥交换
- 仿射迭代密钥协商
- 固定点变换
- 迭代次数恢复
- 共享秘密重建
---

## 一句话结论

双方用同一个仿射 LCG `f(x) = a*x + b mod p` 迭代各自私钥次数生成公开值并再迭代一次得到共享秘密时，只要公开 `a、b、p、种子 s、A=f^k(s)、B=f^t(s)`，攻击者就能先求固定点 `x0 = b/(1-a) mod p`，把关系改写成 `A - x0 = a^k * (s - x0)`，直接算出 `a^k` 再解离散对数得到迭代次数 `k`（本例 `k=12345`，很小），最后对公开值 `A` 再迭代 `k` 次即恢复共享秘密 `f^k(A)`。

## 原理

- **仿射迭代的闭式**：`f^n(x) = a^n*x + b*(1 + a + ... + a^(n-1)) = a^n*x + b*(1 - a^n)/(1 - a) (mod p)`。
- **固定点消去**：令 `x0 = b/(1-a) mod p`（要求 `a != 1` 且 `gcd(1-a, p)=1`），则 `f^n(x) - x0 = a^n * (x - x0) (mod p)`。这样所有"迭代 n 次"的未知都坍缩成一个纯幂 `a^n`。
- **密钥协商结构**：双方公开 `A = f^k(s)`、`B = f^t(s)`，共享秘密为 `f^k(B) = f^t(A)`（仿射迭代可交换）。攻击者由 `A` 与 `s` 得 `a^k = (A - x0) * (s - x0)^(-1) mod p`，只差求出指数 `k`。
- **求指数**：`k` 小（如 12345）时直接 BSGS/暴力或 Sage `discrete_log`；`p-1` 光滑时用 Pohlig-Hellman 逐小因子子群求解再 CRT 合并。求出 `k` 后计算 `secret = f^k(A)`，与 `f^t(B)` 相同。
- **后续危害**：共享秘密常被当作后续密钥材料（本例直接作为 `next_prime` 的输入生成 RSA 模数的一个因子），恢复它即可继续攻破上层加密。

## 触发条件

- 协议公开仿射迭代参数 `a、b、p`、初始种子 `s` 与双方公开值 `A、B`。
- `a != 1` 且 `1-a` 在模 `p` 下可逆（若不可逆需单独分析）。
- 迭代次数 `k` 较小可暴力/BSGS，或 `p-1` 光滑可 Pohlig-Hellman；否则 DLP 不可行。
- 共享秘密用于派生可验证或可利用的后续密钥（如作为素数生成输入、KDF 种子）。

## 利用步骤

1. 计算固定点 `x0 = b * inverse(1-a, p) % p`。
2. 计算 `a_k = (A - x0) * inverse(s - x0, p) % p`，即 `a^k mod p`。
3. 求 `k = discrete_log(Mod(a_k, p), Mod(a, p))`；`k` 小可用 BSGS，`p-1` 光滑时 Sage 自动 Pohlig-Hellman。验证 `pow(a, k, p) == a_k`。
4. 对 `A` 迭代 `f` 共 `k` 次：`secret = f^k(A)`（也可用闭式 `x0 + a^k*(A-x0) mod p` 一步算出）。
5. 用 `secret` 进行后续攻击（如 `p2 = next_prime(secret)` 分解 RSA 模数）。

## PoC

```python
from sage.all import *

p, a, b, s, A = ...  # 协议公开参数
x0 = int(b * inverse_mod(1 - a, p) % p)
a_k = int((A - x0) * inverse_mod(s - x0, p) % p)
k = int(discrete_log(Mod(a_k, p), Mod(a, p)))      # 小 k 也可 BSGS/暴力
assert pow(a, k, p) == a_k
secret = int(x0 + a_k * (A - x0) % p)              # 等价于 f^k(A)
print(secret)
```

## 变体与关联

- **k 较大但 p-1 光滑**：走 Pohlig-Hellman + CRT，见 [[ctf-crypto-pohlig-hellman-smooth-order-prime-dlp]]。
- **b=0**：退化为纯幂 `x*a^n`，DLP 更直接；**a=1**：退化为加法迭代，无固定点可消。
- **公开值 A=B 的退化情形**不影响固定点攻击：攻击者仍可用 `A` 与 `s` 恢复 `k`，再对 `A` 迭代得到共享秘密。
- **关联**：[[ctf-crypto-rsa-shared-secret-nextprime-factor-e4-root-crt]]（本链条的下一步：共享秘密派生 RSA 素数因子）。
- **边界**：`p-1` 含无法分解的大素因子且 `k` 不小则离散对数不可行；若协议只公开 `A、B` 不公开 `s`，固定点公式缺少第二个方程，攻击不成立。

## 检测与防御

- 不要用 LCG/仿射迭代等线性结构做密钥协商；使用标准 DH/ECDH 或 KEM。
- 必须使用时，迭代次数应作为高熵私钥并足够大，且模数 `p` 取安全素数（`p-1` 含大素因子），阻断离散对数。
- 不要把种子 `s` 与双方公开值同时暴露；共享秘密不要直接作为可预测的密钥派生输入。
- 检测：协议参数中出现 `a*x+b mod p` 形式的迭代、固定点 `b/(1-a)` 可求、`p-1` 小因子多，均属高风险设计。
