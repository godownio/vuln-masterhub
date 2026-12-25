---
id: crypto-rsa-dual-affine-hint-cross-exponent-gcd
title: RSA 双仿射提示交叉升幂对齐：n=q·r 下 (a·r+b·q)^e1 与 (b·r+a·q)^e2 取 GCD 分解
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-dual-affine-hint-cross-exponent-gcd
tags:
- rsa
- gcd-factorization
- hint
- binomial
- dual-hint
- ctf-crypto
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1143
  verified_at: '2026-12-13T09:59:27+08:00'
  notes: 已对照原文 ez 双提示 RSA 题核对；交叉升幂与系数配平公式和 exp 一致，玩具 PoC 本机复跑 gcd 得到 r；h0 单提示部分由既有卡覆盖，原题大参数未复跑
url: /docs/crypto/rsa/crypto-rsa-dual-affine-hint-cross-exponent-gcd/
draft: false
kb_aliases:
- 双 hint 交叉幂对齐
- h1^e2 与 h2^e1 GCD 分解
- 交叉系数仿射幂提示
- 模 q·r 双提示分解
- 两式升对方指数后取公因子
---

## 一句话结论

当合数 `n1=q·r` 上给出两个系数互换的仿射幂提示 `h1=(a·r+b·q)^e1 mod n1` 与 `h2=(b·r+a·q)^e2 mod n1` 时，把 `h1` 升到 `e2` 次、乘上 `a^(e1·e2)`，把 `h2` 升到 `e1` 次、乘上 `b^(e1·e2)`，两式在模 `r` 下都化为 `(a·b·q)^(e1·e2)`，差值即 `r` 的倍数，`gcd(差值, n1)` 直接分解 `n1`。

## 原理

- **二项式展开只剩一项**：`(a·r+b·q)^e1` 中所有含 `r` 的项模 `r` 为 0，故 `h1 ≡ (b·q)^e1 (mod r)`；同理 `h2 ≡ (a·q)^e2 (mod r)`。
- **交叉升幂**：`h1^e2 ≡ (b·q)^(e1·e2) (mod r)`，`h2^e1 ≡ (a·q)^(e1·e2) (mod r)`。两式的底数分别缺对方系数，因此再各乘 `a^(e1·e2)` 与 `b^(e1·e2)`，都变成 `(a·b·q)^(e1·e2)`。
- **GCD 取因子**：记 `t=e1·e2`，`A=a^t·h1^e2 mod n1`，`B=b^t·h2^e1 mod n1`，则 `r | (A−B)`；`gcd((A−B) mod n1, n1)` 在 `A−B` 不含 `q` 因子时恰为 `r`（若返回 `n1`，说明该差值同时含 `q`，可交换 a/b 或换用模 q 的对称组合）。
- **为什么需要"交叉"**：若底数不是交叉系数，两式模 `r` 后的常数项相同，直接差取 gcd 即可；交叉设计使单式升幂后仍不相等，必须用系数幂把两边配平，这正是本题的可复用点。
- **后续链路**：本题 `n1=q·r`、另一个提示用于分解 `n2=p·s`，最终解密模数是 `n=p·q`；分解出 `q` 后还需另一个单仿射提示恢复 `p`，再常规 RSA 解密。

## 触发条件

- 给出合数 `n1=q·r` 与两个模 `n1` 的幂提示，底数分别是 `a·r+b·q` 与 `b·r+a·q`（系数互换），指数 `e1`、`e2` 已知且可不等。
- `a`、`b` 为公开常数，与 `q`、`r` 互素；提示没有叠加随机噪声。
- 需要分解 `n1` 才能继续（例如恢复另一因子后组合出真正解密所需的模数）。

## 利用步骤

1. 识别双提示结构：两个底数分别是两个未知因子的线性组合，且系数位置互换。
2. 计算 `t=e1*e2`；`A=pow(a,t,n1)*pow(h1,e2,n1)%n1`；`B=pow(b,t,n1)*pow(h2,e1,n1)%n1`。
3. `d=(A-B)%n1`，`r=gcd(d,n1)`；校验 `1<r<n1` 且 `n1%r==0`。
4. 若 `gcd` 为 `n1`，尝试交换 `a`/`b`、交换 `e1`/`e2`，或构造模 `q` 侧的对称式再取 gcd。
5. 得到 `q=n1//r`；结合其它提示恢复 `p`，按常规 RSA 求 `d` 解密。

## PoC

玩具参数（本机已验证，`gcd` 输出 `1013` 即 `r`）：

```python
from math import gcd

a, b = 2024, 2023
q, r = 1009, 1013
e1, e2 = 113, 629
n1 = q * r

h1 = pow(a * r + b * q, e1, n1)   # (a·r + b·q)^e1 mod n1
h2 = pow(b * r + a * q, e2, n1)   # (b·r + a·q)^e2 mod n1

t = e1 * e2
A = pow(a, t, n1) * pow(h1, e2, n1) % n1
B = pow(b, t, n1) * pow(h2, e1, n1) % n1
print(gcd((A - B) % n1, n1))      # 1013 == r
```

说明：公式以小素数验证成立；未对原题大参数复跑。

## 变体与关联

- 变体：两个底数的非公因子系数相同（`a=b`）时无需配平，直接 `gcd(h1^e2−h2^e1, n1)` 即可。
- 变体：单提示 `(a·p+b)^E mod n` 用费马小定理以 `b^n` 代替秘密指数，见 [[crypto-rsa-affine-in-p-hint-power-gcd-factor]]。
- 变体：提示带小噪声或系数未知时，转为近似 GCD/格方法（[[crypto-rsa-unknown-coefficient-linear-hints-lattice-gcd]]）。
- 关联：[[crypto-rsa-two-linear-hints-small-coefficient-gcd]]（线性小系数提示差值 gcd）、[[crypto-rsa-hint-difference-gcd-factorization]]（多提示同余差值 GCD）。
- 边界：底数含三项及以上、指数/系数抄错、`A−B` 同时含两个因子时 gcd 失效，需要对称构造或联立。

## 检测与防御

- 不要在调试输出/附件中给出任何以私钥因子线性组合为底的幂值，尤其避免同时出现系数互换的两个提示。
- 审计 RSA 题目/实现输出时，对所有 hint 与公开常数做 gcd 预检；真正系统只暴露公钥与密文，并使用 OAEP 等随机化填充。
