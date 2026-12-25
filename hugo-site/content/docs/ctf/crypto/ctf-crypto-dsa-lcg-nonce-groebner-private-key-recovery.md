---
id: ctf-crypto-dsa-lcg-nonce-groebner-private-key-recovery
title: DSA 签名 nonce 由未知参数 LCG 生成：签名方程与 nonce 递推联立，Zmod(q) 上 Gröbner 基消元恢复长期私钥
type: scenario
domain: ctf
path: ctf/crypto
technique: dsa-lcg-nonce-groebner-private-key-recovery
tags:
- ctf
- crypto
- dsa
- lcg
- groebner
- polynomial-ideal
- nonce
- signature
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1121
  verified_at: '2026-12-13T05:57:23+08:00'
  notes: 已对照原文与12张图核对(图12 DSA签名方程s_i*k_i=H(m_i)+x*r_i与k_i=a*k_{i-1}+b)；方程配平9未知量9方程含1冗余、Zmod(q) lex Groebner三角化说明正确；本机sympy groebner(modulus=q)复算得8条一次基多项式并解出157位私钥,sha1(str(x))[:16]作AES-CBC key解出可读明文,与原文exp一致；无比赛名/source/版本声明；dedup与已知nonce偏移/二次关系/LCG参数卡均非同一链
url: /docs/ctf/crypto/ctf-crypto-dsa-lcg-nonce-groebner-private-key-recovery/
draft: false
kb_aliases:
- LCG 生成 nonce
- DSA nonce 递推
- 未知参数 LCG nonce
- k_i=a*k_{i-1}+b
- Gröbner 解签名方程
- 弱随机 nonce
- DSA 私钥恢复
---

## 一句话结论

当同一 DSA 私钥的多条签名所用 nonce 由同一个未知参数的 LCG `k_i = a·k_{i-1} + b (mod q)` 产生时，把 4 条 nonce 递推方程与 5 条签名方程 `s_i·k_i = H_i + x·r_i (mod q)` 联立（未知量 `k_1..k_5, a, b, x` 共 9 个），在 `Zmod(q)` 上求 Gröbner 基，lex 序下基会三角化成每个变量的一次多项式，直接读出长期私钥 x；x 再作为 KDF 输入（如 `sha1(str(x))[:16]`）派生 AES 密钥解密 flag。

## 原理

- **DSA 签名方程**：`s = k^{-1}(H(m) + x·r) mod q`，两边乘 k 得 `H_i + r_i·x - s_i·k_i ≡ 0 (mod q)`；H_i 为消息哈希（按整数取模 q 隐式），r_i、s_i 已知，x 是长期私钥，k_i 是每次签名的新鲜 nonce。
- **nonce 的线性递推**：题目用 `k_i = a·k_{i-1} + b mod q` 依次生成 nonce，a、b 未知；每条递推给出方程 `a·k_i + b - k_{i+1} ≡ 0 (mod q)`。
- **未知量与方程配平**：5 条签名含 5 个 nonce + 私钥 x 共 6 个未知量，本身不可解；4 条递推额外引入 a、b 两个未知量但提供 4 条独立约束，总计 9 个未知量、9 条方程。每条方程次数为 2（`a·k_i`、`r_i·x` 这类乘积），参数随机时系统在模素数 q 下有唯一解。
- **为什么用 Gröbner 基**：它是对多元多项式理想的确定性消元（多元高斯消元的非线性版本）。在 `PolynomialRing(Zmod(q))` 中按字典序求基后，理想被三角化为 `k_1 + c_1, k_2 + c_2, …, a + c_a, b + c_b, x + c_x` 形式的一次多项式；取含 x 的那条求值即 `x = -c_x / coef`，其余 nonce 与 a、b 一并得到。
- **为什么不能只用两条签名消元**：经典"DSA nonce 复用/线性已知"能在两条签名间消去 x 得到 `k_i = A_i·k_0 + B_i`；但这里 a、b 本身未知，各 nonce 之间的关系不是已知常数，必须先解出递推参数，因此用代数消元而不是二维/线性关系格。
- **本地复算**：用原文的 p、q、g、h、msg、sigs、iv、ct，在 sympy 中以 `groebner(F, k1..k5, a, b, x, modulus=q, order='lex')` 求得 8 条一次基多项式（方程组有 1 条冗余），解出 157 位私钥 x，`sha1(str(x))[:16]` 作 AES-CBC 密钥解出可读明文，与原文 exp 结果一致。

## 触发条件

- 同一私钥对 ≥5 条已知消息签名，且 nonce 由同一个 LCG/线性递推生成、递推参数（a、b、初始 k）未知。
- q 为大素数，消息哈希 H_i、签名 (r_i, s_i) 已知；nonce 本身不泄露。
- 私钥 x 或由 x 派生的密钥用于后续加密（如 AES），恢复 x 即可解密目标数据。
- 能运行支持模素数 Gröbner 基的环境（Sage `Ideal.groebner_basis()` 或 sympy `groebner(..., modulus=q)`）。

## 利用步骤

1. 收集同一私钥的多条签名 `(r_i, s_i)` 与消息哈希 `H_i`，确认题目用 LCG 生成 nonce（源码或题面）。
2. 设未知量 `k_1..k_n, a, b, x`，构造方程：`a·k_i + b - k_{i+1} = 0`（递推）与 `H_i + r_i·x - s_i·k_i = 0`（签名），全部在 `Zmod(q)` 下。
3. `Ideal(F).groebner_basis()`（Sage，lex 序）或 sympy `groebner(F, *vars, modulus=q, order='lex')`，得到每个变量的一次基多项式。
4. 取 x 的线性多项式求根得 `x = -常数项 / 一次项系数 mod q`；同时可读出 a、b、nonce 用于校验。
5. 按题目 KDF 从 x 派生密钥（示例为 `sha1(str(x).encode()).digest()[:16]`），解密 iv/ct 得到明文。
6. 校验：用 x 与恢复的 nonce 重算任一条签名，应满足 `r == (g^k mod p) mod q` 与 `s·k ≡ H + x·r (mod q)`。

## PoC

```python
# 需 Sage 或 sympy；下列为 sympy 等价写法（已用原文数据复算通过）
from sympy import symbols, groebner, Poly
from hashlib import sha1
from Crypto.Util.number import inverse
from Crypto.Cipher import AES

k1, k2, k3, k4, k5, a, b, x = symbols('k1 k2 k3 k4 k5 a b x')
F = [a*k1 + b - k2, a*k2 + b - k3, a*k3 + b - k4, a*k4 + b - k5,
     H[0] + r[0]*x - s[0]*k1,
     H[1] + r[1]*x - s[1]*k2,
     H[2] + r[2]*x - s[2]*k3,
     H[3] + r[3]*x - s[3]*k4,
     H[4] + r[4]*x - s[4]*k5]
G = groebner(F, k1, k2, k3, k4, k5, a, b, x, modulus=q, order='lex')
for expr in G.exprs:
    if expr.free_symbols == {x}:
        pe = Poly(expr, x, modulus=q)
        xsol = (-int(pe.coeff_monomial(1)) * inverse(int(pe.coeff_monomial(x)), q)) % q
        break
key = sha1(str(xsol).encode()).digest()[:16]
print(AES.new(key, AES.MODE_CBC, iv).decrypt(ct))
```

Sage 侧对应 `PR.<k1,k2,k3,k4,k5,a,b,x> = PolynomialRing(Zmod(q)); I = Ideal(F).groebner_basis()`，最后一条基多项式对 x 单变量化后求根。

## 变体与关联

- nonce 之间关系已知为 `k_i = A_i·k_0 + B_i` 时用格法恢复 k_0 并伪造签名，见 [[ctf-crypto-dsa-linear-related-nonce-lattice-k0-forgery]]；nonce 为二次关系时用二次同余，见 [[ctf-crypto-dsa-square-related-nonce-quadratic-congruence-key-recovery]]；已知 nonce 偏移见 [[ctf-crypto-dsa-known-nonce-offset-two-signatures-key-recovery]]。
- LCG 参数恢复的其他路线（差分 gcd、Gröbner 直接对输出求解）见 [[crypto-prng-lcg-parameter-recovery-delta-gcd]]、[[crypto-prng-lcg-groebner-basis-parameter-recovery]]；本卡的区别是 nonce 不直接输出，而是藏在签名方程中。
- 变体：nonce 由 MT19937/其他可恢复 PRNG 生成时，先恢复 PRNG 状态再解签名；由高阶线性递推生成时增加未知量照同样建理想。
- 变体：若只知部分消息哈希或非连续签名，可减少变量、补格/枚举。

## 检测与防御

- 签名实现必须为每条消息使用独立 CSPRNG nonce；优先 RFC 6979 这类确定性 nonce（HMAC-DRBG 派生），禁止用 LCG/自定义 PRNG/共享状态生成 nonce。
- 审计特征：代码中 nonce 来自 `a*k+b mod q`、`random` 模块或可预测状态；同一私钥大量签名且 r 值分布异常。
- 检测：对公开签名集做 nonce 关系测试（线性递推拟合、格/代数检测），一旦发现可恢复关系应视为私钥泄露并轮换密钥。
- 防御性设计：即使 nonce 看似随机，也不要让 nonce 序列呈现可代数建模的低维结构。
