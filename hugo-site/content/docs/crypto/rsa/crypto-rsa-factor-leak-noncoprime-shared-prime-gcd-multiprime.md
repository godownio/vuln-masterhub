---
id: crypto-rsa-factor-leak-noncoprime-shared-prime-gcd-multiprime
title: 多素数 RSA 泄露因子 r 且 r 与 n/r 不互素：gcd 提取公共素因子 p 后按 p² 因子计算 φ 解密
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-leaked-factor-noncoprime-gcd-p-squared-phi
tags:
- crypto
- rsa
- factoring
- gcd
- multiprime
- non-squarefree
- euler-theorem
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1103
  verified_at: '2026-12-13T02:09:44+08:00'
  notes: 已对照原文核对：r=t*p使n=p^2*q*t，gcd(n//r,r)=p后按phi=p(p-1)(q-1)(t-1)解密，与原文法二代码一致；test_1=q^2333 mod r、test_2=q^23333 mod r的欧拉定理干扰项推导正确(原文末行23333为笔误)；无图片；PoC未在本机执行
url: /docs/crypto/rsa/crypto-rsa-factor-leak-noncoprime-shared-prime-gcd-multiprime/
draft: false
kb_aliases:
- 泄露因子与 n 不互素
- gcd(n//r, r) 分解
- 含重复素因子的多素数 RSA
- n=p^2*q*t 分解
- 子因子共享素因子
- Euler 定理干扰项
---

## 一句话结论

当 RSA 的模数形如 `n = p·q·r` 且 `r = t·p`（模数里出现了 p 的平方因子），题目又直接给出 `r` 时，`n//r = p·q` 与 `r = t·p` 不互素，`gcd(n//r, r)` 直接给出公共素因子 `p`；随后 `q=(n//r)//p`、`t=r//p`，按 `φ(n)=p(p−1)(q−1)(t−1)` 求逆即可解密。题面里基于欧拉定理构造的 `test_1/test_2`（`q^2333 mod r` 一类）只是干扰，不能分解 `n`。

## 原理

- **模数结构**：`r = t·p` 使 `n = p·q·t·p = p²·q·t`，即 `n` 不是无平方因子数，素因子 `p` 出现两次。
- **gcd 分解**：`n//r = p·q`；`gcd(p·q, t·p) = p`（只要 `q ≠ t`，通常成立；即便相等也会得到 `p·q`，仍可继续拆分剩余部分验证）。`p` 一旦得到，`q=(n//r)//p`、`t=r//p`，全部因子已知。
- **φ 计算**：`φ(p²)=p(p−1)`，`n` 无其他重复因子时 `φ(n)=p(p−1)(q−1)(t−1)`；求 `d=e⁻¹ mod φ(n)` 后 `m=c^d mod n`。
- **欧拉定理干扰项为什么没用**：题面给出 `t1 = 2334 + r − r//p − p`。由 `φ(r)=(t−1)(p−1)=r−t−p+1` 可得 `t1 = φ(r)+2333`，于是 `test_1 = q^{t1} mod r = q^{2333} mod r`；`t2` 同理是 `q^{23333} mod r`。这些值只泄露 `q` 在模 `r` 下的幂，不给出 `p` 或 `q` 本身；想由 `q^2333 mod (t·p)` 反推因子需要额外条件，远不如 `gcd(n//r, r)` 直接。
- **为什么成立**：泄露的因子与模数其余部分共享素因子，等价于泄露了“n 含平方因子”这一结构；gcd 是恢复公共素因子的最小成本操作（多项式时间），之后 RSA 完全瓦解。

## 触发条件

- 模数 `n` 的生成逻辑允许/引入了重复素因子（如 `r = t·p`），且 `n` 与一个非平凡因子 `r`（`1 < r < n`）同时泄露。
- `gcd(r, n//r) > 1`（本例为 `p`）。
- 公钥 `e` 与密文 `c` 已知；能按 `φ(n)` 求模逆（`gcd(e,φ)=1`）。
- 典型 CTF/错误密钥生成场景；真实系统中若 RSA 素数未做互异性校验同样会踩中。

## 利用步骤

1. 计算 `g = gcd(n//r, r)`；若 `g == 1` 则本方法不适用（说明泄露因子与其余部分互素，只是普通因子泄露）。
2. 若 `g` 为合数（如 `q==t` 的情形），对 `g` 继续做 gcd 或试除，直到得到素因子 `p`；验证 `r % p == 0`。
3. `q = (n//r)//p`，`t = r//p`，验证 `p*q*t*p == n`。
4. `phi = p*(p-1)*(q-1)*(t-1)`；`d = inverse(e, phi)`；`m = pow(c, d, n)`；`long_to_bytes(m)` 得明文。
5. 若 `φ(n)` 计算有误（存在其它平方因子），用逐因子公式 `φ(n)=n·∏(1−1/p_i)` 核对。

## PoC

```python
from math import gcd
from Crypto.Util.number import inverse, long_to_bytes

# n, r, e, c 由题目给出
g = gcd(n // r, r)          # g = p
p = g
q = (n // r) // p
t = r // p
assert p * q * t * p == n

phi = p * (p - 1) * (q - 1) * (t - 1)
d = inverse(e, phi)
print(long_to_bytes(pow(c, d, n)))
```

说明：若 `gcd` 返回 `p` 的倍数，先分解该返回值或改与其他因子求 gcd；原文用 `p=gcd(nn,r); q=nn//p; phi=(p-1)*p*(q-1)*(r//p-1)` 得到同一结果。PoC 未在本机执行。

## 变体与关联

- **最简单情形**：`n = p²`（`r` 就是 `p`），`isqrt(n)` 直接分解，见 [[crypto-rsa-perfect-square-modulus-p-squared]]；本例是“平方因子对”只泄露一部分、需要 gcd 组合的情形。
- **跨模数共享素因子**：多把公钥两两 gcd 见 [[ctf-crypto-rsa-shared-prime-batch-gcd]]；本卡是同一模数内部共享素因子，作用域不同。
- **提示值同余 gcd**：`gcd(s_i−s_j, N)` 提取素因子的变体见 [[crypto-rsa-hint-difference-gcd-factorization]]。
- **欧拉/φ 提示类**：已知 `φ` 的倍数或偏移可用 [[crypto-rsa-hint-phi-multiple-equivalent-d-composite-q-coppersmith]] 一类方法；本题的 `test_1/test_2` 不构成可用提示。
- **边界**：泄露因子与 `n/r` 互素（无重复素因子）时 gcd 为 1，只能当普通因子泄露处理；`e` 与 `φ` 不互素时需先约化指数再开根。

## 检测与防御

- 检测/审计：RSA 密钥生成必须验证 `p、q、r…` 两两不等且模数无平方因子（`isqrt`、gcd 自检）；出现 `r = 某素数 × p` 这类“共享素因子”的复用应及时作废密钥。
- 防御：使用标准库生成密钥并校验 `n` 的因子互异；不要把中间因子/子模数输出或写入日志；密钥文件按私密数据管理。
