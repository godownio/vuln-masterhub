---
id: crypto-rsa-affine-in-p-hint-power-gcd-factor
title: RSA hint 为 p 的仿射式的幂：hint=(a·p+b)^E mod n，用 b^E（指数为 q 时改用 b^n）构造模 p 同余，gcd 分解 n
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-affine-in-p-hint-power-gcd-factorization
tags:
- rsa
- gcd-factorization
- hint
- fermat
- binomial
- ctf-crypto
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1041
  verified_at: '2026-12-10T13:05:37+08:00'
  notes: 原文无图片，已对照原文 getflag1/getflag3 代码与 exp 逻辑核对：hint=(2024p+2025)^q 用 b^n 替代 b^q、hint=(g+1111p)^e 直接算 g^e，gcd 后常规解密，均与原文一致；费马推导正确
url: /docs/crypto/rsa/crypto-rsa-affine-in-p-hint-power-gcd-factor/
draft: false
kb_aliases:
- hint = (2024p+2025)^q mod n
- hint = (g+1111p)^e mod n
- 仿射提示幂 gcd
- binomial hint p multiple
- gcd(hint - 2025^n, n)
---

## 一句话结论

当 RSA 提示形如 `hint = (a·p + b)^E mod n` 时，二项式展开后所有含 `p` 的项模 `p` 都为 0，故 `hint ≡ b^E (mod p)`；只要攻击者能算出与 `b^E` 模 `p` 同余的已知值（指数是 e 时直接算 `b^e`；指数是 q 时用 `b^n`，因为 `b^{pq} ≡ b^q (mod p)`），就有 `p | (hint - 已知值)`，`gcd(hint - 已知值, n)` 即恢复 p，随后按常规 RSA 解密。

## 原理

- **二项式展开只剩常数项**：`(a·p + b)^E = b^E + Σ_{k≥1} C(E,k)(a p)^k b^{E-k}`，每一项都含因子 `p`，因此模 `p` 后 `hint ≡ b^E (mod p)`。这与提示的模数 `n=pq` 无关，是模 p 的同余。
- **指数为公开 e 时**：`hint = (g + 1111p)^e mod n`，直接计算 `g^e mod n`，`x = hint - g^e` 是 p 的倍数（模 n 下计算后再 gcd 等价），`gcd(x, n) = p`。
- **指数为 q 时费马补一招**：`hint = (2024p + 2025)^q mod n` 中 `q` 是秘密因子，无法直接算 `2025^q`。但模 `p` 有 `2025^n = 2025^{pq} = 2025^q · (2025^{p-1})^q ≡ 2025^q (mod p)`（费马小定理，`p ∤ 2025`），所以用 `2025^n mod n` 代替 `2025^q`：`gcd(hint - 2025^n, n)` 仍能得到 p。
- **为什么 gcd 命中**：`hint - b^X ≡ 0 (mod p)` 且 `p | n`；只要差值不同时是 q 的倍数，`gcd` 就是 p（若返回 n，改用模 q 的对称构造或对 `hint` 做其他组合）。
- **后续**：`q = n // p`，`φ=(p-1)(q-1)`，`d = e^{-1} mod φ`，`m = c^d mod n`；原文明文按 14 字节分段并用 `b'\x00'` 分隔填充，解密后 `split(b'\x00')[0]` 取回每段。
- **边界**：`b` 必须是已知常数；若 `b` 与 p 不互素（p | b），则 `hint ≡ 0 mod p`，此时 `gcd(hint, n)` 直接命中，属退化情形；若 `gcd` 得到 1，检查指数/常数是否抄错，或提示是否还加了额外随机噪声（需近似 GCD/格方法）。

## 触发条件

- `n=pq`，题目给出一个把 p 线性嵌入底数的幂提示：`hint = (a·p + b)^E mod n`，`a/b` 已知。
- 指数 `E` 为公开的 `e`，或为秘密因子 `q`（可用 `b^n` 替代 `b^q`）、`p`（同理用 `b^n`）。
- `p ∤ b`（费马替换成立；否则直接 gcd 也可）。
- 拿到 p 后能按常规 RSA 求 d 解密。

## 利用步骤

1. 识别提示结构：底数是 `a·p + b`（p 的一次式），指数为 e 或 p/q。
2. 若指数 = e：计算 `g = pow(b, e, n)`；若指数 = q 或 p：计算 `g = pow(b, n, n)`。
3. `x = (hint - g) % n`，`p = gcd(x, n)`；验证 `1 < p < n` 且 `n % p == 0`。
4. 若 `p` 不对，尝试 `gcd((hint - g), n)` 的绝对值、或构造模 q 的对称提示（把 p、q 角色互换）。
5. `q = n // p`，求 `d` 解密；若明文分段，按分隔符拆段并拼接。
6. 回验 `pow(a*p + b, E, n) == hint`（需要知道 E；q 未知时用解出的 p/q 验证一致性）。

## PoC

```python
from math import gcd
from Crypto.Util.number import long_to_bytes, inverse

# 情形 1：hint = (g + 1111p)^e mod n
n, c, hint, e = ..., ..., ..., 0x10001
g = 20242025
p = gcd((hint - pow(g, e, n)) % n, n)

# 情形 2：hint = (2024p + 2025)^q mod n（q 未知，用 n 次方替代）
b = 2025
p = gcd((hint - pow(b, n, n)) % n, n)

q = n // p
d = inverse(e, (p - 1) * (q - 1))
m = pow(c, d, n)
print(long_to_bytes(m).split(b'\x00')[0])
```

说明：两段代码分别对应原文 getflag1/getflag3 的 exp 思路；原文未打印最终 flag 字符串但 exp 完整。未在本机复跑原题。

## 变体与关联

- 变体：底数改成 `a·p + b·q + c` 或更高次多项式时，仍可用"模 p 只剩与 p 无关部分"的思路，但已知项可能同时依赖 q，需要联立或枚举。
- 变体：指数为 `q` 时若 `b` 与 p 不互素则退化；若提示带小噪声，转近似 GCD/格。
- 关联：[[crypto-rsa-hint-difference-gcd-factorization]]（多组提示共享模 p 残差的差值 gcd，本卡是"单提示 + 攻击者构造同余值"的变体）、[[crypto-rsa-two-linear-hints-small-coefficient-gcd]]（线性提示小系数组合）、[[crypto-rsa-binomial-hints-pq-squared-quadratic-residue-bits]]（二项式提示在 n=pq² 下的奇偶项抵消）。
- 边界：`gcd` 返回 n 时说明差值同时含 p、q，可尝试 `hint - b^X` 的不同幂次/模 q 对称构造。

## 检测与防御

- 本卡为 RSA 题目/实现缺陷技法；工程上不要在提示/调试输出中给出任何以私钥因子为底数或指数的幂值，线性嵌入 p 的底数也不例外。
- 检测：审计 RSA 输出中是否存在 `(a·p+b)^E mod n` 形式的值；对泄露的 hint 与公开常数做 gcd 预检；RSA 应使用 OAEP 等随机化填充并隐藏一切模 p/mod q 的同余信息。
