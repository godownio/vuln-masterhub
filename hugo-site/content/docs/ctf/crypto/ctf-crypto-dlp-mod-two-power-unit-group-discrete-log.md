---
id: ctf-crypto-dlp-mod-two-power-unit-group-discrete-log
title: 模 2^k 离散对数：底数取奇数即落在单位群，群阶 2^(k−1) 完全光滑，sympy/sage discrete_log 直接解出指数还原消息
type: scenario
domain: ctf
path: ctf/crypto
technique: dlp-mod-two-power-unit-group-discrete-log
tags:
- ctf
- crypto
- dlp
- sympy
- sage
- pohlig-hellman
- smooth-order
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1121
  verified_at: '2026-12-13T05:36:58+08:00'
  notes: 已对照原文核对；模2^k单位群阶2^(k-1)光滑、Pohlig-Hellman逐位求解、sympy参数顺序说明正确；独立复算m/c均奇(511/512位),discrete_log(2**512,c,m)得343位指数,pow校验成立,long_to_bytes得可读明文;无比赛名/source/版本字段;dedup与素数域PH/BSGS卡非同一场景
url: /docs/ctf/crypto/ctf-crypto-dlp-mod-two-power-unit-group-discrete-log/
draft: false
kb_aliases:
- 2^k 离散对数
- 模 2 的幂 DLP
- 2-adic 单位群
- discrete_log sympy
- 光滑阶 2 幂
- 模数 2**512
---

## 一句话结论

当题目给出 `c ≡ m^x (mod 2^k)`（m 为奇数）且提示"模数是 2 的幂"时，求指数 x 的离散对数问题看起来很大（模数 2^512），但单位群 `(Z/2^k)^*` 的阶只有 `2^(k−1)`、因子全为 2，Pohlig-Hellman 退化为逐位求解，sympy 的 `discrete_log(2**k, c, m)` 或 Sage 的 `discrete_log(Mod(c, 2**k), Mod(m, 2**k))` 几秒内直接返回 x；若 x 是 flag 字节串转成的整数，`long_to_bytes(x)` 即得明文。

## 原理

- **群结构**：模 2^k 的乘法群中，可逆元恰为所有奇数，共 2^(k−1) 个，群阶是 2 的纯幂、完全光滑（没有任何大素因子）。任何奇数底 m 的阶都整除 2^(k−1)，离散对数问题因此没有大子群保护。
- **Pohlig-Hellman 在 2 幂群上的形态**：把指数按 2 进制逐位确定——先在最低位 2 阶子群判定 x mod 2，再升到 4 阶、8 阶……每次只多决定一个比特，复杂度多项式级；sympy/sage 的 `discrete_log` 内部实现了这套分解，可直接调用。
- **可解的前提**：底数 m 与目标 c 都必须是单位（奇数）。若 m 是偶数，`m^x mod 2^k` 会带 2 因子，与奇数目标矛盾；若 c 是偶数则方程组无解。题目给的 m（511 位）、c（512 位）都是奇数，自然满足。
- **参数顺序陷阱**：sympy 的签名是 `discrete_log(n, a, b)`，求的是 `b^x ≡ a (mod n)`（a 是目标、b 是底数），与直觉的 (底数, 目标) 相反——本题 `discrete_log(2**512, c, m)` 即求 `m^x ≡ c`；用反了会得到错误结果或报错。Sage 则是 `discrete_log(目标, 底数)`。
- **指数范围**：x 是 flag 字节转整数（43 字节 ≈ 343 位），远小于群阶 2^511，求解结果唯一且有实际意义；解出后以 `pow(m, x, 2**k) == c` 校验。
- **本地复算**：`discrete_log(2**512, c, m)` 秒级返回 343 位指数，`pow(m, x, 2**512) == c` 成立，`long_to_bytes(x)` 直接得到 flag 格式的可读明文。

## 触发条件

- 模数为 2 的幂（或更一般地，乘法群阶完全光滑/小素因子），提示中明确给出模数。
- 底数与目标均为奇数（单位），题目形式为 `c = pow(m, secret, 2**k)` 或 `pow(2**k, ...)` 一类指数隐藏。
- 指数（明文/flag 的数值）小于群阶，通常在 2^k 内。
- 环境可运行 sympy 或 Sage（纯 Python 的 sympy 即可）。

## 利用步骤

1. 从题目确认模数 `p = 2**k`、底数 m、目标 c，并检查 m、c 均为奇数。
2. 调用 `x = discrete_log(p, c, m)`（sympy，求 m^x ≡ c mod p）；Sage 侧 `x = discrete_log(Mod(c, p), Mod(m, p))`。
3. 校验 `pow(m, x, p) == c`。
4. `long_to_bytes(x)` 得到明文/flag；若结果字节不可读，检查参数顺序或 x 是否需要取模群阶。

## PoC

```python
from sympy.ntheory import discrete_log
from Crypto.Util.number import long_to_bytes

p = 2**512
# 输入 m（底数）, c（目标）
assert m & 1 and c & 1

x = discrete_log(p, c, m)      # sympy: 求 m**x ≡ c (mod p)
assert pow(m, x, p) == c
print(long_to_bytes(x))
```

Sage 等价写法：

```python
from sage.all import *
x = int(discrete_log(Mod(c, 2**512), Mod(m, 2**512)))
```

## 变体与关联

- 素数域光滑阶（p−1 小因子）的 Pohlig-Hellman + CRT，见 [[ctf-crypto-pohlig-hellman-smooth-order-prime-dlp]]；本卡是模数为 2 幂、群阶纯 2 因子的极端光滑情形。
- 部分光滑/多模数场景的 DLP 见 [[ctf-crypto-multibase-power-gcd-modulus-lambda-dlp]]、[[ctf-crypto-matrix-group-dlp-determinant-reduce-pohlig-hellman]]、[[ctf-crypto-quaternion-norm-dlp-bsgs]]。
- 若指数空间小（如只有几十位），也可直接 BSGS/暴力，见 [[ctf-crypto-bsgs-exbsgs-discrete-log-sqrt-n]]。
- 变体：模数为光滑合数 n（如多个小素数幂乘积）时同理，逐个素因子 PH + CRT。

## 检测与防御

- 出题/实现侧：任何以"大模数"（2^512）制造难度错觉的 DLP 题，只要群阶光滑就无安全性；设计时先分解群阶，含大素因子才安全。
- 密码学防御：基于离散对数的密钥交换必须使用大素数阶子群（安全素数/Schnorr 群、椭圆曲线素数阶群），不得使用 2 的幂模数或光滑阶群。
- 分析侧：见到 DLP 先算群阶并试分解（`factor(p-1)` / 模数为 2^k 时直接 PH），再决定是否需要 BSGS/格等重型工具。
