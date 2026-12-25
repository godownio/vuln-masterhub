---
id: ctf-crypto-rsa-hint-phi-multiple-equivalent-d-composite-q-coppersmith
title: RSA hint=2d+246810·e·φ 取半仍是等价私钥；powmod 解出合数 q 按素因子求 φ；Coppersmith 前按两位十进制拼候选明文
type: scenario
domain: ctf
path: ctf/crypto
technique: rsa-hint-phi-multiple-equivalent-d-composite-q-coppersmith
tags:
- ctf
- crypto
- rsa
- hint
- private-exponent
- coppersmith
- composite-factor
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-20'
verification:
  verified_by: verifier-V967
  verified_at: '2026-11-20T07:15:03+08:00'
  notes: 该题无图片，逐段对照原文文本与代码：hint=2*d+246810*e*phi → d=hint//2 且 e*(d+123405*e*phi)≡e*d≡1(mod phi) 数学成立；原文 q=powmod(c,d,n) 非素数、分解 3*78234041 后 phi=(r-1)*(p-1)*(3-1)*(78234041-1)；Coppersmith 段按已知高位拼 m 并对 (m+x)^5-c 求小根，均与卡一致。仿射脚本 a=b=9 来自原文。假设计算未跑（无 sage/题目参数）。dedup 与 dp-leak/hastad/affine-broadcast 等卡均 related 不同题。未设 affected_versions（CTF 题解）。未复现。
url: /docs/ctf/crypto/ctf-crypto-rsa-hint-phi-multiple-equivalent-d-composite-q-coppersmith/
draft: false
kb_aliases:
- RSA 等价私钥 d+k·φ
- hint//2 直接当私钥
- 合数 q 求 phi
- 仿射加密脚本
- 缺两位十进制 Coppersmith
---

## 一句话结论

RSA 题给出的 hint 若形如 `2*d + 246810*e*phi`，取半得到 `d' = d + 123405*e*phi`，因为 `e*d' ≡ e*d ≡ 1 (mod phi)`，`d'` 仍是等价私钥，可直接解密而无需还原原始 d；`pow(c,d,n)` 解出的 q 可能是合数，需分解为素因子（原文 `q = 3 * 78234041`）后重算 φ；明文只缺少量十进制位时，先按已知高位拼候选再上 Coppersmith 小根。

## 原理

- **等价私钥**：RSA 解密只要求 `e*d ≡ 1 (mod φ(n))`。对任意整数 k，`e*(d + k*e*φ) = e*d + k*e²*φ ≡ 1 (mod φ)`，所以 `hint // 2 = d + 123405*e*φ` 可直接用于 `pow(c, d', n)`；加 φ 的倍数不会破坏解密（与 φ 同余类内的指数均有效）。
- **加密脚本是仿射加密**：题目把 Python 加密脚本按 `y=(a*x+b) mod 26` 处理，原文通过关键词对比得出 `a = 9, b = 9`，先解出脚本再读参数。
- **合数 q 的 φ**：用等价私钥解出 `q = pow(c, d, n)` 后 q 未必是素数；若 `q = 3 * 78234041` 则 `n = p*q*r` 的欧拉函数要按素因子展开：`φ = (r-1)*(p-1)*(3-1)*(78234041-1)`，再 `d = inverse(e, φ)` 正常解密。
- **Coppersmith 条件**：低指数 e=5，明文 m 只有少量低位十进制未知；Coppersmith 需要未知量足够小，先按已知高位枚举/拼接候选 m（原文穷举两位十进制数字），再对 `f(x)=(m+x)^e - c` 求小根（beta=1，按 N^(beta²/d-ε) 取界）。
- **为什么有效**：把“恢复 d”转换成“找到同余类中的任意代表元”，避免了不可解的原像；合数分解与候选枚举都是为把参数整理成 Coppersmith 可解形式。

## 触发条件

- 题目泄露与私钥相关的线性 hint，其中含 φ 的倍数项（取半/取模后仍与 d 同余 φ）。
- `powmod` 结果可能是合数，需要自己分解；`n` 无常规分解入口。
- 低指数 e 且明文有已知高位、未知位很少（十进制 1-3 位）。

## 利用步骤

1. 先解仿射加密拿到加密脚本（a=b=9），读取 n、c、hint。
2. `d1 = hint // 2`，`q = pow(c, d1, n)`；若解出的不是明文而是中间量，继续按题目结构处理。
3. 分解合数 q（如 3 × 78234041），按素因子展开 φ，求 `d = inverse(e, φ)` 解密。
4. 若明文仍缺少量十进制位，按已知高位枚举候选 m，构造 `(m+x)^e - c` 上 Coppersmith 求小根。

## PoC

```python
import gmpy2
from Crypto.Util.number import long_to_bytes

# 1) hint = 2*d + 246810*e*phi -> 取半仍是等价私钥
d = hint // 2                # d + 123405*e*phi
q = gmpy2.powmod(c, d, n)    # 某中间量/合数 q

# 2) q 为合数时按素因子展开 phi（原文 q = 3 * 78234041）
phi = (r - 1) * (p - 1) * (3 - 1) * (78234041 - 1)
d2 = gmpy2.invert(e, phi)
m = gmpy2.powmod(c, d2, n)
print(long_to_bytes(m))

# 3) 明文缺少量十进制位时，按已知高位拼候选 m 调 Coppersmith（m 遍历候选）
# f = (m + x)^e - c 在 Zmod(N) 上求小根，XX = ceil(N**((beta**2/dd) - epsilon))
```

说明：`r` 为 `n // p // q` 校验得到的剩余因子；Coppersmith 片段依赖 sage 的 `coppersmith_howgrave_univariate`。

## 变体与关联

- [[crypto-rsa-dp-leak-enumerate-k-factorization]]：同样利用“指数与 φ 的关系”做私钥侧攻击。
- [[crypto-rsa-common-private-exponent-multiprime-lattice]]：私钥指数的其它泄露形态。
- [[ctf-crypto-rsa-hastad-broadcast-e3-crt]]：低指数 + Coppersmith/开根的经典组合；[[crypto-rsa-affine-broadcast-crt-coppersmith]]：同样含仿射变换多项式形式的广播小根。
- 变体：hint 为 `k*d + c*e*phi` 的其它线性组合时，取 `hint/k` 并验证 `e*d' ≡ 1`；q 为多个素因子乘积时逐个展开 φ。

## 检测与防御

- 本卡为 CTF 题解技巧。真实系统：不要泄露任何与 d 线性相关的量；使用标准库生成/使用私钥，私钥指数按 λ(n) 或 φ(n) 计算并做一致性校验；避免把加密脚本/源码随题下发。
