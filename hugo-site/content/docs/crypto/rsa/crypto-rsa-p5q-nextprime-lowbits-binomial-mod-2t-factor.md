---
id: crypto-rsa-p5q-nextprime-lowbits-binomial-mod-2t-factor
title: RSA 模数 p^5·q 且 p=nextprime(低 t 位清零的随机数)：n mod 2^t 二项式消项得 k^5·q，爆破素数间隔恢复 q 后开五次根
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-p5q-nextprime-lowbits-binomial-mod-2t-factor
tags:
- crypto
- rsa
- nextprime
- binomial
- low-bits
- factorization
- multiprime
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1151
  verified_at: '2026-12-13T11:46:00+08:00'
  notes: 已对照原文全文与 img/01-03 核对；低位清零+nextprime 的二项式消项、k^5·q 位长估算与五次根恢复推导复算无误；p5 误代 phi 仍可解密的注记结论正确；未填 affected_versions 正确
url: /docs/crypto/rsa/crypto-rsa-p5q-nextprime-lowbits-binomial-mod-2t-factor/
draft: false
kb_aliases:
- RSA n=p^5*q
- 高次幂素因子模数
- nextprime 低位清零
- 模 2^t 二项式展开
- 五次幂 RSA 分解
---

## 一句话结论

若密钥生成先取随机数 u 并把低 t 位清零（`u = (u >> t) << t`），再 `p = nextprime(u)`、q 为普通素因子、`n = p^5·q`，则 `p ≡ k (mod 2^t)`（k=p−u 为素数间隔），二项式展开后 `n ≡ k^5·q (mod 2^t)`；当 t 足够大（如 t=414、q 为 326 位、k<1500 时 k^5·q < 2^381 < 2^414），`n mod 2^t` 恰好等于 k^5·q，枚举 k 做整除即恢复 q，再对 n//q 开五次根得 p 并求 φ 解密。

## 原理

- **低位清零**：`u = (u >> t) << t` 使 u 的低 t 位全为 0，即 `u ≡ 0 (mod 2^t)`。
- **p 的模 2^t 形态**：`p = u + k`（k 为 nextprime 的素数间隔，1024 位输入下通常小于 1500，约 11 位），故 `p ≡ k (mod 2^t)`。
- **二项式消项**：`n = p^5·q = (u+k)^5·q`。展开 `(u+k)^5` 后，所有含 u 的项都带 2^t 因子，模 2^t 只剩 k^5，因此 `n ≡ k^5·q (mod 2^t)`。
- **为什么能直接除出来（无二次取模）**：估算 `k^5·q` 的位长：k < 2^11 时 k^5 < 2^55，q 为 326 位，乘积 < 2^381；而模数 2^414 更大，所以 `n mod 2^414 = k^5·q` 是精确等式而非同余，`(n mod 2^414) // k^5 = q` 一步除出。
- **恢复 p**：n // q = p^5，用整数五次根（如 `sympy.integer_nthroot(p5, 5)`）还原 p；φ(n) = φ(p^5)·φ(q) = p^4·(p−1)·(q−1)，d = e⁻¹ mod φ(n)，m = c^d mod n。
- **原文写法注**：wp 直接把 `p5 = n // q`（即 p 的五次方）代进 `phi = p^4·(p−1)·(q−1)` 仍能解密，因为 p5^4·(p5−1) = P^20·(P^5−1) = φ(p^5)·P^16·(P^4+P^3+P^2+P+1)，是真 φ 的整数倍，e 的逆模该倍数后仍满足模 φ 同余；但这依赖恒等式，正规做法应开五次根后再算 φ。

## 触发条件

- 模数含高次幂素因子（本例 `n = p^5·q`），且高次因子 p 由“随机数低位清零后再 nextprime”生成；位移 t 已知或可猜。
- 溢出条件成立：`m·log2(k) + log2(q) < t`（m 为幂次），保证 k^m·q 不越过 2^t，模后得到精确值。
- k 可枚举（素数间隔小）；q 未见特殊结构，仅靠整除与素性检验过滤。

## 利用步骤

1. 计算 `nn = n % (2**t)`。
2. 枚举 k（如 2..10^6，实际素数间隔远小于此）：若 `nn % k**5 == 0`，令 `q_cand = nn // k**5`；验证 `q_cand` 为素数且 `n % q_cand == 0`，命中即 q。
3. `p5 = n // q`，`p = integer_nthroot(p5, 5)` 的整数根，验证 `p**5 == p5`。
4. `phi = p**4 * (p-1) * (q-1)`，`d = inverse(e, phi)`，`m = pow(c, d, n)`，按填充约定取明文。

## PoC

```python
from sympy import isprime, integer_nthroot
from Crypto.Util.number import inverse, long_to_bytes

nn = n % (2 ** t)                       # t 为已知的低位清零位数
q = None
for k in range(2, 10 ** 6):
    if nn % (k ** 5) == 0:
        qc = nn // (k ** 5)
        if qc > 1 and isprime(qc) and n % qc == 0:
            q = qc
            break

p5 = n // q
p, exact = integer_nthroot(p5, 5)       # p 为真素因子
assert exact
phi = p ** 4 * (p - 1) * (q - 1)
d = inverse(e, phi)
print(long_to_bytes(pow(c, d, n)))
```

玩具参数（t=96、q 20 位、p 128 位）已验证：枚举命中真实间隔 k、开出精确五次根、φ 计算正确；并验证了用 p5 直接代入 φ 公式所得值是真 φ 的整数倍。

## 变体与关联

- 通用化：`n = p^m·q`、`p = nextprime(u 低 t 位清零)`，只要 `m·bitlen(k) + bitlen(q) < t`，模 2^t 后剩 `k^m·q`，枚举 k 后对 `nn // k^m` 做整除与素性验证即可；幂次 m 与位移 t 的组合决定可行上界，可先按 n 的位长与 q 的猜测位长反推。
- 若换成“u 高 t 位固定/已知”而非低位清零，则走 Coppersmith 类高位泄露路线，与本卡的精确模小幂不同。
- 与既有卡的区别：`crypto-rsa-perfect-square-modulus-p-squared` 是 n=p² 直接开方；`crypto-rsa-binomial-hints-pq-squared-quadratic-residue-bits` 是 n=p·q² 且依赖外部提示；本卡无任何 hint，仅靠低位对齐 + 模 2^t 的二项式消项，且需处理 p 的高次幂（五次）与多素因子欧拉函数。

## 检测与防御

- 审计 keygen：随机数是否被移位/截断后送入 nextprime；n 是否含高次幂因子（可对 n 做小指数整数开根试探，或用 gcd(n, derivative-like 构造) 检测完全幂结构）。
- 防御：素数必须由 CSPRNG 直接生成，不裁剪低位、不做 nextprime(弱随机值)；使用标准 RSA 库生成双素数模数；对生成结果断言 n 无高次幂因子（如对常见 m 检查 n 是否为完全 m 次幂的必要条件）。
