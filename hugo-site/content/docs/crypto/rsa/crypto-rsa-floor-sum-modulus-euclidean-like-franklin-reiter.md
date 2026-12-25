---
id: crypto-rsa-floor-sum-modulus-euclidean-like-franklin-reiter
title: RSA 模数由超大 floor-sum 生成：类欧几里得 O(log) 求 Σi·⌊(ai+b)/c⌋ 得 y=next_prime，再按 gcd(e,y-1) 直接解密或仿射相关消息多项式 GCD 恢复 m
type: scenario
domain: crypto
path: crypto/rsa
technique: floor-sum-modulus-euclidean-like-affine-related-message
tags:
- crypto
- rsa
- related-message
- floor-sum
- euclidean-like
- polynomial-gcd
- hgcd
- next-prime
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1111
  verified_at: '2026-12-13T03:33:24+08:00'
  notes: 已通读原文全文核对（本文无图片）：三题中第一题xorsa（hint2直接给因子、e=2026与phi不互素走降指数开根）与第二题低404位DLP（p-1部分分解+子群DLP+CRT+小范围爆破）均被既有verified卡覆盖，合并正确。新卡聚焦第三题：y0=sum i*floor((a*i+b)/c) i=0..n、y=next_prime(y0)、c3=m^e mod y与c4=(a*m+b)^e mod y、tips称e与y-1互素可当素数直接求d解密、否则Sage中gcd(x^e-c3,(a*x+b)^e-c4)取线性因子，均与原文一致。卡内f/g/h三项递归已用5000组随机小参数（N<=60、a<=80、b<=120、c<=80）与暴力求和独立复算，全部一致；原文代码中^误用为异或的笔误在卡内已按数学语义写成平方，属合理修正。dedup：最相近为既有相关消息/hgcd卡（trigram<=0.134），但不含floor-sum模数恢复，判new成立，关联链接正确。原文未给CVE/版本区间，未填affected_versions；无sources字段；标题/别名/正文无比赛名。未验证点：大数实例未复跑。
url: /docs/crypto/rsa/crypto-rsa-floor-sum-modulus-euclidean-like-franklin-reiter/
draft: false
kb_aliases:
- 类欧几里得算法求 floor sum
- 超大求和生成 RSA 模数
- Σ i*floor((a*i+b)/c) 快速计算
- next_prime 模数恢复
- 仿射相关消息攻击
- gcd(e, y-1)=1 直接解密
- 三项 floor-sum 互相递归
---

## 一句话结论

当题目不直接给模数，而是定义 `y0 = Σ_{i=0}^{n} i·⌊(a·i+b)/c⌋`（`n` 为 1024 位大素数，逐项累加不可行）、再取 `y = next_prime(y0)` 作为 RSA 模数，并用同一大指数 `e` 加密 `m` 与 `a·m+b` 两个仿射相关明文时：用类欧几里得（Euclidean-like）三项互相递归可在 O(log) 内同时求出 `Σ⌊·⌋`、`Σ⌊·⌋²`、`Σ i·⌊·⌋`，得到 `y0` 与 `y`；随后若 `gcd(e, y-1)=1`（模数实为素数，属出题缺陷）可直接 `d=e⁻¹ mod (y-1)` 解密 `c3`，否则用半 GCD 求 `gcd(x^e−c3, (a·x+b)^e−c4)` 的线性因子恢复 `m`。

## 原理

- **模数形态**：`q_i = ⌊(a·i+b)/c⌋`，`y0 = Σ_{i=0}^{n} i·q_i`，`n` 巨大（如 1024 位素数），`y0` 约 2048 位；`y = next_prime(y0)`。由于加密用 `m^e mod y` 与 `(a·m+b)^e mod y`，拿到 `y` 才能继续。
- **类欧几里得求和**：先把 `a、b` 对 `c` 取余，拆出 `q_i = α·i + β + p_i`（`α=a//c`、`β=b//c`、`p_i=⌊(a'·i+b')/c⌋`），则
  - `Σ q_i = Σ p_i + α·Σi + β·(N+1)`
  - `Σ q_i² = Σ p_i² + 2α·Σ i·p_i + 2β·Σp_i + α²·Σi² + 2αβ·Σi + β²·(N+1)`
  - `Σ i·q_i = Σ i·p_i + α·Σi² + β·Σi`
  三项互为依赖，可一并递归。当 `a<c` 且 `b<c` 时用翻转恒等式把参数换成 `(c, c−b−1, a, M−1)`（`M=(a·N+b)//c`），使 `(a,c)` 按欧几里得方式下降，总复杂度 O(log)。
- **素数模数的捷径**：`y` 为素数时 `φ(y)=y−1`；若 `gcd(e, y−1)=1`，`d=e⁻¹ mod (y−1)`、`m=c3^d mod y` 直接还原，不需要相关消息攻击——这是出题把“合成模数”写成素数的常见缺陷。
- **仿射相关消息攻击**：同一模数同一指数下 `m1=m`、`m2=a·m+b`，构造 `F1(x)=x^e−c3`、`F2(x)=(a·x+b)^e−c4`，二者都以 `x=m` 为根，`gcd(F1,F2)` 含一次因子 `x−m`；`e` 很大时用半 GCD（half-gcd）加速（细节见既有卡 [[crypto-rsa-related-message-polynomial-hgcd-large-e]]）。
- **next_prime 修正**：`y0` 算出后调用 `next_prime` 向上找素数，后续所有运算以 `y` 为准。

## 触发条件

- 题目只给 `a,b,c,n,e,c3,c4`，模数 `y` 需按公式自行计算；`n` 大到无法逐项求和（≥数百万项或超大整数循环）。
- 两个密文共享同一模数与指数，明文关系已知（本例 `m2=a·m+b`）；或 `y` 为素数且 `gcd(e,y−1)=1` 可直接解。

## 利用步骤

1. 用类欧几里得递归实现 `f(N)=Σ⌊(ai+b)/c⌋`、`g(N)=Σ⌊·⌋²`、`h(N)=Σ i·⌊·⌋`（三项互相调用）。
2. 计算 `y0 = h(n, a, b, c)`，`y = next_prime(y0)`。
3. 先检查捷径：若 `isPrime(y)` 且 `gcd(e, y−1)==1`，`d=pow(e,-1,y-1)`，`m=pow(c3,d,y)` 直接结束。
4. 否则在 `Z_y[x]` 中构造 `x^e−c3` 与 `(a·x+b)^e−c4`，用半 GCD 求 GCD，取首一一次式常数项取负得 `m`。
5. `long_to_bytes(m)` 得明文。

## PoC

```python
from math import gcd

def _f(a, b, c, N):                          # Σ floor((a*i+b)/c), i=0..N
    if a == 0: return (N + 1) * (b // c)
    if a >= c or b >= c:
        return (N * (N + 1) // 2) * (a // c) + (N + 1) * (b // c) + _f(a % c, b % c, c, N)
    M = (a * N + b) // c
    return N * M - _f(c, c - b - 1, a, M - 1)

def _g(a, b, c, N):                          # Σ floor(...)²
    if a == 0: return (N + 1) * (b // c) ** 2
    if a >= c or b >= c:
        return (_g(a % c, b % c, c, N) + 2 * (a // c) * _h(a % c, b % c, c, N)
                + 2 * (b // c) * _f(a % c, b % c, c, N)
                + (N * (N + 1) * (2 * N + 1) // 6) * (a // c) ** 2
                + N * (N + 1) * (a // c) * (b // c) + (N + 1) * (b // c) ** 2)
    M = (a * N + b) // c
    return N * M * (M + 1) - _f(a, b, c, N) - 2 * _h(c, c - b - 1, a, M - 1) - 2 * _f(c, c - b - 1, a, M - 1)

def _h(a, b, c, N):                          # Σ i*floor((a*i+b)/c)
    if a == 0: return (N * (N + 1) // 2) * (b // c)
    if a >= c or b >= c:
        return _h(a % c, b % c, c, N) + (N * (N + 1) * (2 * N + 1) // 6) * (a // c) + (N * (N + 1) // 2) * (b // c)
    M = (a * N + b) // c
    return (M * N * (N + 1) - _g(c, c - b - 1, a, M - 1) - _f(c, c - b - 1, a, M - 1)) // 2

# y0 = _h(a, b, c, n)；y = gmpy2.next_prime(y0)
# 捷径：m = pow(c3, pow(e, -1, y - 1), y)   （y 为素数且 gcd(e,y-1)==1 时）
# 通用：Sage 中 gcd(x^e - c3, (a*x+b)^e - c4) 取线性因子
```

三项递归已用小参数暴力求和核对一致；`e` 很大时多项式 GCD 需 Sage/FLINT 或自实现 HGCD。

## 变体与关联

- 相关消息攻击与半 GCD 的细节、复杂度与取根方法见 [[crypto-rsa-related-message-polynomial-hgcd-large-e]]、[[crypto-rsa-franklin-reiter-affine-related-message]]。
- 若模数由其它整数序列（幂和、LCG 状态等）定义，同样先找 O(log) 求和/通项再入攻击，参见 [[crypto-rsa-lcg-exponent-leak-power-sums-franklin-reiter]]。
- 若 `y` 实际为合数且 `gcd(e, φ(y))` 不互素，可按 [[crypto-rsa-e-not-coprime-phi-reduced-inverse-root]] 的降指数开根处理。

## 检测与防御

- 密码协议中不要用可被短公式闭合的“大数和”充当模数/参数，模数必须来自秘密随机素数；`e` 与 `gcd(e,φ)` 必须为 1。
- 相关消息攻击的根治是随机化填充（OAEP），使两条明文不再保持已知仿射关系。
- CTF 防守方自测：检查模数是否为素数、`e` 是否与 `φ` 互素、是否存在已知的明文多项式关系。

## 备注

原文给出完整解法与可运行代码，本卡将三项递归整理为紧凑实现并已用随机小参数与暴力求和逐项核对；大数实例未在本机复跑。原文『tips』指出 `e` 与 `y−1` 互素可直接解密，已在卡内作为捷径变体保留。
