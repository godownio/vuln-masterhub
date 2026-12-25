---
id: crypto-rsa-multiprime-crt-exponents-recombine-without-e
title: 多素数 RSA 泄露 dp/dq/dr/ds 但不给 e：对 φ/(p−1) 各模数做广义 CRT 重建等价私钥指数解密
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-multiprime-crt-exponents-recombine-without-e
tags:
- crypto
- rsa
- multiprime
- crt
- partial-key
- dp-leak
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1103
  verified_at: '2026-12-13T02:09:50+08:00'
  notes: 已对照原文核对：四素数n=p*q*r*s给出dP..dS=d mod phi/(p-1)与c不给e，对四个非互素模数广义CRT得D后pow(c,D,n)解密，与原文libnum.crt代码一致；lambda(n)整除lcm(模数)的论证成立；sympy需check=False已注明；PoC未在本机执行
url: /docs/crypto/rsa/crypto-rsa-multiprime-crt-exponents-recombine-without-e/
draft: false
kb_aliases:
- 多素数 RSA 无 e
- dp dq dr ds CRT
- CRT 指数重建 d
- 广义 CRT 非互素模数
- 不给 e 解密
- CRT exponent leak
---

## 一句话结论

当多素数 RSA（如 `n=p·q·r·s`）把四个素数 `p,q,r,s` 和 CRT 指数 `dP=d mod φ/(p−1)`、`dQ=d mod φ/(q−1)`、`dR=d mod φ/(r−1)`、`dS=d mod φ/(s−1)` 一起给出、却不给公钥指数 `e` 时，可以对这四个（互不素）模数做广义中国剩余定理，重建出与 `d` 在 `lcm(各模数)` 下同余的解 `D`；由于每个 `p−1` 都整除其余模数，`λ(n)` 必整除该 `lcm`，故 `D` 与真私钥在模 `λ(n)` 下等价，`c^D mod n` 即可解密，完全不需要 `e`。

## 原理

- **构造**：`n = p·q·r·s`，`φ = (p−1)(q−1)(r−1)(s−1)`。题目的 CRT 指数定义为
  `dP = d mod [φ/(p−1)] = d mod [(q−1)(r−1)(s−1)]`，其余同理。
  即四个同余式 `D ≡ dP (mod nn1)`、…，其中 `nn1..nn4` 分别是三个 `(p_i−1)` 的乘积。
- **广义 CRT**：四个模数两两并不互素（任意两个都共享两个 `(p_i−1)` 因子的公因子），普通 CRT 会报错，需要用支持非互素模数的合并算法（逐对 `merge`，兼容性检查 `D1 ≡ D2 mod gcd(m1,m2)`），解在 `L = lcm(nn1,nn2,nn3,nn4)` 下唯一。因为四个同余式都来自同一个 `d`，兼容性天然成立。
- **为什么重建出的 D 能解密**：`λ(n) = lcm(p−1, q−1, r−1, s−1)`。每个 `(p−1)` 都整除 `nn2、nn3、nn4`（它们都含该因子），因此也整除 `L`，于是 `λ(n) | L`，`D ≡ d (mod λ(n))`。对无平方因子的 `n`，由 Carmichael 定理 `c^D ≡ c^d (mod n)`，用 `D` 当指数就能解出明文。
- **为什么不需要 e**：常规解密要先 `d = e⁻¹ mod φ`；这里 `d` 的信息已经以“模若干因子的余数”形式泄露，CRT 把它拼回一个等价指数，全程不出现 `e`（题面也刻意不输出 `e`）。
- **与两素数 dp/dq 的关系**：两素数标准定义是 `dp = d mod (p−1)`、`dq = d mod (q−1)`，同样可 CRT 出 `d mod lcm(p−1,q−1)` 再解密；本题把定义改成 `d mod φ/(p−1)` 的四素数形式，思路一致。
- **成立条件**：四个 `nn_i` 的 lcm 覆盖 `λ(n)`（本例恒成立）；`c` 与 `n` 互素（否则可直接由 `gcd(c,n)` 分解，另走一路）。

## 触发条件

- 多素数 RSA（≥3 个素数），泄露全部素数 `p,q,r,s` 与每个素数对应的 CRT 指数 `dP..dS`。
- 公钥指数 `e` 未知（或不可用）；密文 `c` 已知。
- 能对非互素模数做广义 CRT（自写合并或库函数带 `check=False`）。
- 明文在 `[0,n)` 且标准 RSA（无填充或填充已知）。

## 利用步骤

1. 由 `p,q,r,s` 计算 `φ` 与四个模数 `nn1=φ//(p−1)`、`nn2=φ//(q−1)`、`nn3=φ//(r−1)`、`nn4=φ//(s−1)`。
2. 对 `(dP, nn1), (dQ, nn2), (dR, nn3), (dS, nn4)` 做广义 CRT，得到 `D`（若用 sympy `crt`，需关闭互素检查或自行实现合并）。
3. `m = pow(c, D, n)`，`long_to_bytes(m)`；若得到乱码，检查 `D` 是否需要加上 `L` 的倍数（一般不需要，因 `D` 与 `d` 模 `λ` 同余）。
4. 验证：`pow(m, e, n) == c`（若能猜到/恢复 `e`）或明文格式（`flag{...}`）。
5. 若某两个模数不兼容（`D1 ≢ D2 mod gcd`），说明题面指数定义不在同一 `d` 下，需要重新审题。

## PoC

```python
from Crypto.Util.number import long_to_bytes
from sympy.ntheory.modular import crt

phi = (p - 1) * (q - 1) * (r - 1) * (s - 1)
nn = [phi // (p - 1), phi // (q - 1), phi // (r - 1), phi // (s - 1)]
cc = [dp, dq, dr, ds]

D, L = crt(nn, cc, check=False)   # 非互素模数的广义 CRT
print(long_to_bytes(pow(c, int(D), n)))
```

说明：sympy 的 `crt` 默认 `check=True` 会拒绝非互素模数，需 `check=False`；原文用 `libnum`/其它实现得到同一结果（`d=crt([dp,dq,dr,ds],[nn1,nn2,nn3,nn4])`）。PoC 未在本机执行。

## 变体与关联

- **两素数 dp/dq 泄露**：不重建 `d` 而分别算 `c^dp mod p`、`c^dq mod q` 再对明文做 CRT，见 [[crypto-rsa-dp-dq-both-leak-crt-recombine-without-e]]；本卡是多素数、指数层面的广义 CRT。
- **其它部分密钥暴露**：dp 高位二元 Coppersmith 见 [[crypto-rsa-dp-high-bits-bivariate-coppersmith]]，多素数部分密钥格攻击见 [[crypto-rsa-multiprime-partial-key-coppersmith]]，共同私钥指数多素数格见 [[crypto-rsa-common-private-exponent-multiprime-lattice]]。
- **提示同余 gcd**：若泄露的是某因子同余的提示值，用 [[crypto-rsa-hint-difference-gcd-factorization]] 分解。
- **边界**：只泄露一个 CRT 指数且素数未知时信息不足；模数非无平方因子时需按实际 `λ(n)` 校验；`c` 与 `n` 不互素时改为 gcd 分解。

## 检测与防御

- 检测/审计：RSA 实现不应输出 CRT 指数或“模 φ 各因子”的私钥派生量；日志/调试信息中出现 `dp/dq/dr/ds` 视为密钥泄露事件。
- 防御：私钥派生数据只在硬件/受保护环境内使用；多素数 RSA 使用标准库与校验；一旦 CRT 指数泄露，立即作废并轮换密钥。
