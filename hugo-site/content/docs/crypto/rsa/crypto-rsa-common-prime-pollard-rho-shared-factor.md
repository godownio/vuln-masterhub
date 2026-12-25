---
id: crypto-rsa-common-prime-pollard-rho-shared-factor
title: Common Prime RSA：p−1 与 q−1 共享大素数因子时用 x^(N−1)+3 的 Pollard rho 快速分解
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-common-prime-pollard-rho-modified
tags:
- rsa
- common-prime
- pollard-rho
- factorization
- shared-factor
- weak-keygen
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1107
  verified_at: '2026-12-13T02:43:14+08:00'
  notes: 已对照原文与图07/08核对：p=2ga+1、q=2gb+1、n-1=2gh、h=2gab+a+b、f(x)=x^(n-1)+3 mod n、Floyd 判环 rho 与原文脚本一致；2048位n/1000位g/gamma约0.49/a b 约24位与原文参数一致；未本机复跑
url: /docs/crypto/rsa/crypto-rsa-common-prime-pollard-rho-shared-factor/
draft: false
kb_aliases:
- Common Prime RSA
- 共因子素数 RSA
- p-1 q-1 共享大因子
- 改进 Pollard rho x^(N-1)+3
- McKee-Pinch rho
- 共模素数生成缺陷
---

## 一句话结论

当 RSA 素数按 `p = 2·g·a + 1`、`q = 2·g·b + 1` 生成且 `g` 是一个大素数（如 2048 位 `n` 下 `g` 约 1000 位，`γ = log_n g ≈ 0.49` 接近 1/2）时，`p−1` 与 `q−1` 共享大因子 `g`，且 `n − 1 = 2·h·g`（`h = 2gab + a + b`）；把 Pollard rho 的迭代函数换成 `f(x) = x^(n−1) + 3 (mod n)`（McKee–Pinch 给出的最优形式），可在接近常数的时间内分解 `n`、恢复 `p`、`q` 并解密。

## 原理

- 生成结构：`p = 2ga + 1`、`q = 2gb + 1`，`g` 为大素数，`a`、`b` 为小素数。于是 `n − 1 = (2ga+1)(2gb+1) − 1 = 4g²ab + 2ga + 2gb = 2g·(2gab + a + b)`，记 `h = 2gab + a + b`，则 `n − 1 = 2gh`。
- `p − 1 = 2ga`、`q − 1 = 2gb` 都以 `g` 为大公因子。由于 `g ≈ n^0.49` 而 `p ≈ n^0.5`，`a = (p−1)/(2g)` 和 `b` 很小（本文参数下约 24 位），即 `p−1`、`q−1` 的“剩余部分”极小。
- 修改 rho 的动机：取 `f(x) = x^(n−1) mod p` 时，`(x^(2g))^h` 中的 `x^(2g)` 落在 `p−1` 的 `a` 阶小商群内（`a` 很小），迭代序列模 `p` 很快进入短环/碰撞；`+3` 是论文推荐的佐料项，用于打散平凡不动点并保持“最优”。于是 rho 的 `gcd(|f^i(x) − f^{2i}(x)|, n)` 只需很少迭代就能暴露 `p`。
- McKee–Pinch 的结论：普通 `f(x)=x²+1` 在共因子素数场景下不保证快速碰撞，而 `f(x) = x^(n−1) + 3 (mod n)` 是最优的简单选择——`n−1` 是 `2gh` 的倍数，使模 `p`、模 `q` 的映射同时因共享因子 `g` 而退化。
- 分解出 `p` 后按标准 RSA 计算 `d = e⁻¹ mod φ(n)` 解密；若 `e` 与 `φ` 不互素，则对各自素因子分别求根再 CRT。

## 触发条件

- 拿到公钥 `(n, e)`，且怀疑/已知密钥生成采用 Common Prime RSA 结构：`gcd(p−1, q−1)` 含大素数因子 `g`，`γ = log_n g` 接近 1/2（例如 2048 位 `n`、1000 位 `g`）。
- 能运行大整数幂模与 GCD（Python `pow`/`gmpy2`/GMP 即可，不需要 LLL 或大内存）。
- `a`、`b` 足够小（`g` 越大、剩余部分越小，rho 越快）；若 `g` 占比接近极限，迭代次数接近常数。
- rho 的随机初值可能需要重试若干轮。

## 利用步骤

1. 确认结构假设：计算 `n−1`，若后续 rho 很快命中则验证；也可从生成脚本/参数猜测 `γ`。
2. 定义迭代函数 `f(x) = (pow(x, n−1, n) + 3) % n`。
3. 标准 Floyd 判环：随机 `a`，`b = f(a)`；循环计算 `p = gcd(|a − b|, n)`，若 `p` 为中庸因子则返回，若 `p == n` 则换初值重来，否则 `a = f(a)`、`b = f(f(b))`。
4. 得到 `p`、`q` 后计算 `φ(n) = (p−1)(q−1)`、`d = inverse(e, φ)`，`m = pow(c, d, n)`。
5. 用 `p*q == n` 校验，必要时对多个候选因子去重。

## PoC

```python
from math import gcd
from random import randrange

def f(x, n):
    return (pow(x, n - 1, n) + 3) % n

def rho(n):
    while True:
        a = randrange(2, n)
        b = f(a, n)
        while True:
            p = gcd(abs(a - b), n)
            if p == n:          # 本初值失败，换一个
                break
            if p > 1:
                return p, n // p
            a = f(a, n)
            b = f(f(b, n), n)

p, q = rho(n)
phi = (p - 1) * (q - 1)
d = pow(e, -1, phi)        # Python 3.8+
m = pow(c, d, n)
print(long_to_bytes(m))
```

## 变体与关联

- 普通 Pollard rho（`f(x)=x²+1`）在无共享因子的随机模数上期望 `O(n^1/4)`；本卡利用 `p−1`、`q−1` 的共享大因子 `g` 把模 `p` 的序列压进小商群，属于“结构化弱密钥”专用变体。
- 若 `g` 不够大（`γ` 明显小于 1/2），rho 仍可能有效但迭代数增加；此时可考虑利用 `gcd(n−1, a·p+b·q)` 等代数关系的格方法，或对 `p−1` 的共因子做 Coppersmith 部分因子攻击。
- 与 `ctf-crypto-rsa-shared-prime-batch-gcd` 的区别：那张卡是多个模数之间共享素因子 `p`；本卡是单个模数内部 `p−1`、`q−1` 共享因子 `g`，攻击对象与数学结构不同。
- 与 `crypto-rsa-pollard-pminus1-smooth-prime` 的区别：`p−1` 光滑攻击针对单个 `p−1` 全部小因子；本卡的 `g` 是接近 `√n` 的**大**因子，靠 rho 变体而非 `p−1` 分解。

## 检测与防御

- 密钥生成自检：生成 `p`、`q` 后计算 `gcd(p−1, q−1)`，若大于 2 且含大素数因子，应弃用重生成；安全要求是 `p−1`、`q−1` 除 2 外无公共因子，且各自含大素数因子。
- 使用标准库生成 RSA 密钥（OpenSSL 等），不要自写“素数 = 2ga+1 共享 g”的生成器；对第三方密钥可用 `gcd(p−1,q−1)=2` 等性质抽检（需要私钥材料时）。
- 若必须做带辅助素数的快速密钥生成（如服务器辅助 RSA），应验证辅助方未复用同一 `g`，并对 `γ` 做上界检查。
- 代码审计要点：搜索形如 `p = 2*g*a + 1`、`q = 2*g*b + 1` 的生成代码，确认 `g` 不复用或足够小。
