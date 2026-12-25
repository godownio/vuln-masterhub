---
id: crypto-rsa-cyclotomic-factor-quotient-ring-coefficient-gcd
title: RSA 模数含分圆关系因子 q=Φ_k(p)：随机 k 次商环上 α^n 落入 F_p，系数 gcd 分解 n
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-cyclotomic-factor-quotient-ring-coefficient-gcd
tags:
- crypto
- rsa
- factorization
- cyclotomic
- quotient-ring
- polynomial
- gcd
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1125
  verified_at: '2026-12-13T06:38:09+08:00'
  notes: 已对照原文核对；分圆关系与 α^n 落入 F_p 的推导正确；已修正非一次项表述为非常数项正次数项
url: /docs/crypto/rsa/crypto-rsa-cyclotomic-factor-quotient-ring-coefficient-gcd/
draft: false
kb_aliases:
- q=1+p+...+p^{k-1}
- 分圆多项式因子
- 随机商环系数 gcd
- Φ_k(p) 因子 RSA
- alpha^n 模 p 落入素域
---

## 一句话结论

当 `n=p*q*r` 的一个因子与另一个因子存在分圆关系 `q = 1+p+...+p^{k−1} = (p^k−1)/(p−1) = Φ_k(p)`（`k` 小，如 5）且 `q` 为素数时，可在 `Z_n` 上随机取 `k` 次多项式 `f` 构造商环，随机元素 `α` 求 `α^n`；只要 `f mod p` 不可约（概率约 `1/k`），`α^n` 在模 `p` 下必落入素域 `F_p`，其非常数项（正次数项）系数被 `p` 整除，取 `gcd(系数, n)` 即得 `p`，重复几次即可分解 `n`。

## 原理

- **分圆关系**：`q = 1+p+...+p^{k−1}` 等价于 `p^k − 1 = (p−1)·q`，即 `p^k ≡ 1 (mod q)`，且 `q` 整除 `p^k−1`。
- **商环构造**：取随机 `k` 次多项式 `f ∈ Z_n[x]`，令 `R = Z_n[x]/(f)`。若 `f mod p` 不可约，则 `R mod p ≅ GF(p^k)`。
- **α^n 落入 F_p 的推导**：在 `GF(p^k)` 中任意 `α` 满足 `α^(p^k−1) = 1`。令 `β = α^q`，则
  `β^(p−1) = α^(q(p−1)) = α^(p^k−1) = 1`，故 `β ∈ F_p^*`。
  又 `n = p·q·r`，所以 `α^n = α^(p·q·r) = β^(p·r)`；因 `β ∈ F_p^*` 且 `p ≡ 1 (mod p−1)`，有 `β^(p·r) = β^r ∈ F_p^*`。
- **系数泄露 p**：`α^n` 在 `GF(p^k)` 中等于素域元素，对应到多项式表示即所有非常数项（正次数项）系数 `≡ 0 (mod p)`；取任意非零次系数与 `n` 做 gcd 就得到 `p`（若为常数项，则 `≡ β^r ≠ 0 mod p`，不要取常数项）。
- **概率与重试**：随机 `k` 次多项式在 `F_p` 上不可约的概率约 `1/k`（`k=5` 时约 20%）；失败时换 `f` 或 `α` 重试即可。小参数模拟（`k=5`、约 40 次随机）中命中 `p` 的比例与 `1/k` 一致。
- **为什么 q 自身不干扰**：该推导只用到模 `p` 的域结构；模 `q`、模 `r` 不会产生同样的零系数结构，因此 gcd 命中的是 `p`，之后 `q = 1+p+...+p^{k−1}`、`r = n/(p*q)` 直接得到。

## 触发条件

- `n = p*q*r`（或至少两个因子 `p、q`），`q = Φ_k(p) = 1+p+...+p^{k−1}` 为素数，`k` 较小（如 2~10）。
- `p` 为素数且 `n` 公开；有使用 `n` 的 RSA 密文。
- 可在 Sage 中对 `Z_n` 的多项式环做随机商环与多项式幂运算。
- `k` 小使商环维数小、`α^n` 的模幂可快速计算。

## 利用步骤

1. 从题面识别 `q = 1+p+...+p^{k−1}` 的分圆关系（或由 `q` 的表达式反推）。
2. 在 `R = Z_n[x]` 中随机取 `k` 次首一多项式 `f`，构造商环 `Q = R.quo(f)`。
3. 取随机元素 `α ∈ Q`，计算 `α^n`，提取其一次项系数（或任一非零次系数）。
4. 计算 `g = gcd(系数, n)`；若 `g ∈ (1, n)` 则得到 `p`，否则换 `f/α` 重试。
5. `q = sum(p^i for i in range(k))`，`r = n // (p*q)`；验证 `n % (p*q) == 0` 且 `q、r` 为素数。
6. 计算 `φ = (p−1)(q−1)(r−1)`，`d = inverse(e, φ)` 解密。

## PoC

```python
# Sage
n, e, c = ...
k = 5
R = Zmod(n)['x']
while True:
    f = R.random_element(k)          # 随机 k 次多项式
    Q = R.quo(f)
    t = Q.random_element() ** n
    g = gcd(ZZ(list(t)[1]), n)       # 取 x^1 系数；常数项不可用
    if g not in (1, n):
        p = g
        break
q = sum(p ** i for i in range(k))
assert n % (p * q) == 0
r = n // (p * q)
phi = (p - 1) * (q - 1) * (r - 1)
print(long_to_bytes(int(pow(c, inverse_mod(e, phi), n))))
```

## 变体与关联

- **k 变化**：`q=p+1`（k=2）、`q=p^2+p+1`（k=3）等同构；把商环次数换成对应 `k` 即可。若 `k` 较大，不可约概率约 `1/k` 下降，但单次计算仍可行。
- **因子数量变化**：`n=p*q` 时拿到 `p` 即分解；`n=p*q*r*...` 时其余因子由除法得到。
- **其他"因子间多项式关系"**：如 `q=p^2+a`、`q=next_prime(p)` 等结构，可尝试用类似的环论/格论方法，见 [[crypto-rsa-structured-prime-class-group-factor]]、[[crypto-rsa-next-prime-square-moduli-continued-fraction]]。
- **一般分解卡**：[[crypto-rsa-shared-prime-batch-gcd]]、[[crypto-rsa-fermat-close-prime-factorization]]。
- **边界**：`q` 必须确实为 `Φ_k(p)` 且为素数；若 `q` 非素数或关系不成立，`α^n` 的零系数推导失效。`f mod p` 不可约是概率事件，需循环重试；取常数项或 `gcd` 恰为 `n` 时换随机元素。

## 检测与防御

- 素数因子必须独立随机生成，禁止用另一因子经 `1+p+...+p^{k−1}` 等分圆/多项式关系派生；否则模数存在可利用的环论结构。
- 密钥生成应使用标准库并做因子独立性检查；对自研多素数 RSA 尤其要避免"结构化的第二个素数"。
- 检测：检查 `n` 的因子间是否存在 `q = (p^k−1)/(p−1)` 关系；出现小 `k` 分圆多项式结构即高风险。
