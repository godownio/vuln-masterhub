---
id: crypto-rsa-small-crt-exponent-jochemsz-may-lattice
title: 小 CRT 指数 RSA 格攻击：e·d_p−1=k(p−1)，按 Jochemsz-May 多项式族与理想 variety 分解 N
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-small-crt-exponent-jochemsz-may-ideal-variety
tags:
- crypto
- rsa
- crt-exponent
- lattice
- lll
- coppersmith
- ideal-variety
- factorization
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1125
  verified_at: '2026-12-13T06:38:04+08:00'
  notes: 已对照原文核对；独立验证文中恢复的 p 整除 N、q 为素数且用 e 解密得可读 flag；完整格脚本未复跑，卡内已标注 medium
url: /docs/crypto/rsa/crypto-rsa-small-crt-exponent-jochemsz-may-lattice/
draft: false
kb_aliases:
- 小 CRT 指数攻击
- small secret CRT-exponent
- d_p 很小分解 N
- e·d_p−1=k(p−1)
- 双变量格 + ideal variety
---

## 一句话结论

当 RSA 使用 CRT 解密且私钥指数分量 `d_p = d mod (p−1)` 很小（`d_p < N^δ`），而公钥指数 `e ≈ N^α`、素因子 `p ≈ N^β` 满足 Jochemsz-May 小 CRT 指数攻击的界时，可由 `e·d_p − 1 = k(p−1)` 出发，构造以 `f(x,y)=x(N−y)+N` 为核心的双变量多项式族，用 LLL 得到多个短向量多项式，再求理想 variety 的公共根 `y=p`，从而在不知道 `d` 的情况下分解 `N` 并解密。

## 原理

- **CRT 指数的关系式**：`d_p` 满足 `e·d_p ≡ 1 (mod p−1)`，因此存在整数 `k` 使 `e·d_p − 1 = k(p−1)`。`d_p` 小意味着 `k` 与 `p` 的某种组合规模远小于 `N`。
- **双变量多项式**：攻击使用 `f(x,y) = x(N − y) + N`。在 `y=p` 时 `f(x,p) = x·p·(q−1) + p·q ≡ 0 (mod p)` 对任意 `x` 成立，因而 `(x0, p)` 是模未知因子 `p` 的小根；由 `e·d_p` 关系给出的辅助变量 `x` 上界约为 `N^(α+β+δ−1)`，`y` 的上界为 `N^β`，第三变量 `z=q` 的上界为 `N^(1−β)`，并利用 `y·z = N` 做单项式归约。
- **格构造与 LLL**：把 `f^i · e^(m−i) · x^j · z^s` 与 `f^i · e^(m−i) · y^j · z^s` 展开成多项式族，按 `y·z ↔ N` 归约、按 `X、Y、Z` 的界缩放系数，得到整系数矩阵；LLL 后短向量对应在根处取值很小的多项式。
- **理想 variety 求根**：把这些短向量多项式连同 `y·z − N` 组成理想，对若干多项式子集求 `variety(ring=ZZ)`，公共零点中即包含 `y0 = p`；拿到 `p` 后 `q = N // p`，按常规 RSA 解密。
- **为什么可行**：`d_p` 的上界 `δ` 与 `e、p` 的规模共同决定了双变量小根问题的可解性；当 `α、β、δ` 落在论文的界内（示例 `α≈1、β=0.30、δ=0.10`）时，格中的短向量能唯一锁定 `p`，把分解 `N` 从指数级降到多项式级。

## 触发条件

- RSA 使用 CRT，已知 `N、e` 与至少一个密文，且 `d_p（或 d_q）` 显著小（`< N^δ`，示例约 `N^0.10`）。
- `p` 与 `q` 位宽接近或已知较小因子的比例 `β`；`e ≈ N^α`，`α、β、δ` 满足小 CRT 指数攻击的界（示例 `α≈1、β=0.30、δ=0.10`）。
- 可实现双变量 Coppersmith/LLL 与理想 variety 计算（Sage）。
- 拿到因子后存在可解密的密文与指数。

## 利用步骤

1. 估计 `α = log_N e`、`β = log_N p`（由 `p` 的预期位宽或已知信息）、`δ = log_N d_p` 的上界。
2. 取 `X = N^(α+β+δ−1)`、`Y = N^β`、`Z = N^(1−β)`，核心多项式 `f(x,y)=x(N−y)+N`。
3. 固定小次数 `m`（示例 `m=5`），按 `tau、sigma` 公式生成 `f^i·e^(m−i)·x^j·z^s` 与 `y^j·z^s` 两组多项式；对每个单项式按 `y·z → N` 归约并乘上相应的 `N^k` 系数。
4. 形成整数系数矩阵（按 `X、Y、Z` 缩放），LLL 约化，把短向量按同一缩放还原成多项式。
5. 构造理想 `[y*z − N, ...reduced_polys]`，对子集求 `variety(ring=ZZ)`，取整数解中的 `y0` 作为 `p`；验证 `N % p == 0`。
6. `q = N // p`，`d = inverse(e, (p−1)(q−1))`，解密密文并校验明文格式。

## PoC

```python
# Sage 骨架；完整多项式选择/归约较长，按文中脚本实现
N, e, c = ...
alpha = log(e, N)
beta, delta = 0.30, 0.10
X = ceil(2 * N^(alpha + beta + delta - 1))
Y = ceil(2 * N^beta)
Z = ceil(2 * N^(1 - beta))

P.<x, y, z> = PolynomialRing(ZZ)
f = x * (N - y) + N
# 1) 生成 f^i * e^(m-i) * x^j * z^s 与 f^i * e^(m-i) * y^j * z^s
# 2) 按 y*z -> N 归约单项式并缩放 X/Y/Z，构造矩阵
# 3) LLL 后回代成多项式，与 y*z - N 组成 Ideal
# 4) Ideal(...).variety(ring=ZZ) 的解中取 y0 = p
p = y0
assert N % p == 0
q = N // p
d = inverse_mod(e, (p - 1) * (q - 1))
print(long_to_bytes(int(pow(c, d, N))))
```

## 变体与关联

- **只有 d_q 小**：对 `q` 对称处理，或交换 `β → 1−β`。
- **已知 d_p 的部分位 / 泄露**：若 `d_p` 直接泄露，可枚举 `k` 用 `e·d_p−1` 与 `N` 求 gcd 分解，见 [[crypto-rsa-dp-leak-enumerate-k-factorization]]。
- **小私钥 d（非 CRT 分量）**：走 Wiener/Boneh-Durfee 类攻击，见 [[crypto-rsa-crt-hints-small-d-lattice-wiener-like]]。
- **一般 Coppersmith 小根**：见 [[crypto-rsa-amm-nth-root-mod-p-unit-roots-crt]]、[[crypto-rsa-pem-pq-highbits-bivariate-coppersmith]]。
- **边界**：`δ` 超过界或 `e` 太小/太大导致 `α+β+δ` 不满足条件时格攻击失败；实现依赖 Sage 的 ideal variety，实际多项式子集选择需要调参；本卡未在本机复跑完整格脚本，但已用题目给出的恢复因子验证 `p | N` 且 `e` 解密得到可读明文。

## 检测与防御

- RSA 密钥生成与 CRT 实现应保证 `d_p、d_q` 与 `d` 同等规模，不能为了加速而对 CRT 指数做小指数化/截断。
- 使用标准库生成密钥；自定义实现应校验 `gcd(e, p−1)=1` 且 `d_p` 由完整 `d` 约减得到。
- 检测：私钥参数中 `d_p` 的位长远小于 `p`、`e` 接近 `N` 量级、CRT 指数明显偏小，均为小 CRT 指数攻击的可利用信号。
