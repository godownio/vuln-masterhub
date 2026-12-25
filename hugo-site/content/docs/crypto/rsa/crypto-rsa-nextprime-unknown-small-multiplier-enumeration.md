---
id: crypto-rsa-nextprime-unknown-small-multiplier-enumeration
title: RSA 素数生成 q=nextprime(k·p+b)、乘数为未知小素数：枚举 k 用 isqrt(n//k) 近似 p 重放 nextprime 分解 n
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-nextprime-unknown-small-multiplier-enumeration
tags:
- rsa
- factorization
- nextprime
- structured-prime
- brute-force
- weak-keygen
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1139
  verified_at: '2026-12-13T09:20:20+08:00'
  notes: 已对照原文全文与 4 张图片核对：q=nextprime(getPrime(16)*p+38219)、b=38219、isqrt(n//k) 恰等于 p 的推导均成立；PoC 回退为玩具参数本地跑通，注释输出已修正为 n//p_guess 得 q=11113。原文未标受影响版本，未填。
url: /docs/crypto/rsa/crypto-rsa-nextprime-unknown-small-multiplier-enumeration/
draft: false
kb_aliases:
- q=nextprime(getPrime(16)*p+b)
- 未知小乘数枚举
- 乘数爆破分解 RSA
- isqrt(n//k) 近似 p
- 16 位乘数 nextprime 关系
- 结构化素数关系枚举
---

## 一句话结论

若 RSA 密钥生成用 `q = nextprime(k·p + b)`，其中乘数 `k` 未知但取值空间很小（如 `getPrime(16)`，仅 2^15~2^16 间的素数），可枚举 `k`：对每个候选算 `p ≈ isqrt(n // k)`，重放 `q = nextprime(k·p + b)` 并用 `n % q == 0` 验证，即可在 16 位量级的枚举内分解 `n`、恢复私钥并解出被加密的秘密。

## 原理

- 生成关系：`q = nextprime(k·p + b) = k·p + b + x`，`x ≥ 0` 是 nextprime 造成的素间隔，远小于 `p`。
- 乘积：`n = p·q = k·p² + (b+x)·p`，于是 `n // k = p² + p·(b+x)/k`。
- 开方近似：因为 `k ≥ 2^15` 而 `b`（文中 38219）与素间隔 `x`（约几百）之和小得多，`p·(b+x)/k < 2p`，所以 `p² ≤ n//k < (p+1)²`，`isqrt(n // k)` 恰好等于 `p`，没有误差。
- 重放验证：`k·p + b < q` 且 `q` 就是其后的第一个素数，`nextprime(k·p + b)` 精确还原 `q`；再用 `n % q == 0` 确认。即使个别 `k` 上近似不成立，枚举循环也会自动跳过。
- 为什么危险：`k` 取 16 位素数时，候选只有几千个，每个候选做一次 big-int 除法/开方，秒级即可穷尽；`q` 与 `p` 的关联彻底破坏了两素数的独立性。

## 触发条件

- 可获取（或从附件/源码推断出）模数生成脚本，形式为 `q = nextprime(k*p + b)`，`k` 来自范围有限的随机源（如 `getPrime(16)`），`b` 为固定小常数。
- 只有公钥 `(n, e)` 与密文，无需其他泄漏。
- 若 `k` 从全体整数而非素数中抽取，等价枚举全部候选即可。

## 利用步骤

1. 由生成脚本确定乘数取值范围，如 `getPrime(16)` → 遍历 `range(2**15, 2**16)` 中的素数。
2. 对每个候选 `k`：`p_guess = isqrt(n // k)`，`q_guess = nextprime(k * p_guess + b)`。
3. 检查 `n % q_guess == 0`，命中则 `q = q_guess`、`p = n // q`；否则继续下一个 `k`。
4. `phi = (p-1)*(q-1)`，`d = invert(e, phi)`，按常规 RSA 解密得到明文（本例解出的是另一个 69-bit 秘密指数，再用于后续密文）。

## PoC

最小验证（玩具参数 `p=1009, k=11, b=3`，已本地跑通，输出 `(11, 1009, 11113)`）：

```python
from math import isqrt

def is_prime(n):
    i = 2
    while i * i <= n:
        if n % i == 0:
            return False
        i += 1
    return n >= 2

def next_prime(n):
    n += 1
    while not is_prime(n):
        n += 1
    return n

p, k0, b = 1009, 11, 3
n = p * next_prime(k0 * p + b)

for k in range(2, 100):
    p_guess = isqrt(n // k)
    q_guess = next_prime(k * p_guess + b)
    if n % q_guess == 0:
        print(k, p_guess, n // p_guess)   # 11 1009 11113（p_guess=p，n//p 即 q）
        break
```

真实规模（1024-bit `p`、`k = getPrime(16)`、`b = 38219`）时把 `is_prime/next_prime` 换成 `gmpy2.is_prime/next_prime`、`isqrt` 换成 `gmpy2.iroot(x, 2)[0]`，同样循环到命中即可。

## 变体与关联

- 乘数 `k` 已知时无需枚举，直接 `isqrt(n // k)` 即得 `p`（同知识库既有的素数倍数关系开方手法）。
- 乘数范围稍大但 `p` 的高位有泄漏时，可转为 Coppersmith 部分素因子问题；`b = 0` 时即 `q = nextprime(k·p)`。
- 与"nextprime 确定性链""小种子素数生成"同属弱密钥生成：只要 `q` 由 `p` 经确定性/弱随机函数导出，就可能被枚举重放。

## 检测与防御

- 密钥生成中禁止用 `nextprime(k·p + b)` 之类与 `p` 线性相关的函数导出 `q`；`p`、`q` 应由独立 CSPRNG 分别生成，并校验 `|p − q|` 足够大。
- 静态审计时搜索 `nextprime(`、`prevprime(`、`* p +`、`getPrime(16)` 等组合；渗透场景中遇到自实现 RSA 密钥生成器先看 `q` 是否由 `p` 派生。
- 发现此类密钥应立即更换，历史密文视为已泄露。
