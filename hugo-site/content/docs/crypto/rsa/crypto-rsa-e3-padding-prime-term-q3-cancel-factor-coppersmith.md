---
id: crypto-rsa-e3-padding-prime-term-q3-cancel-factor-coppersmith
title: RSA e=3 且填充含 777·p+666：乘 q³ 消去 mod n 中的 p 项，对未知因子 p 用 Coppersmith 小根恢复短明文
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-e3-prime-embedded-padding-q3-cancel-coppersmith
tags:
- crypto
- rsa
- e3
- padding
- coppersmith
- small-roots
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1153
  verified_at: '2026-12-13T12:06:41+08:00'
  notes: 已对照原文与全部6张公式图核对：c=(m*2^k+777p+666)^3 mod n 乘 q^3 消去 777pq 项、得模未知因子 p 的三次多项式小根、small_roots(X=2^160,beta=0.45) 的推导与 WP 代码一致；卡内已注明严格为模 p 而非模 n。与既有已知前后缀(模 n 全因子)Coppersmith 卡触发条件不同，--force 成立；未填 affected_versions 符合预期。
url: /docs/crypto/rsa/crypto-rsa-e3-padding-prime-term-q3-cancel-factor-coppersmith/
draft: false
kb_aliases:
- 777p+666 填充 RSA
- q^3 消去 p 项
- 模因子 Coppersmith 小根
- e=3 自造填充分解
- prime-embedded padding RSA
---

## 一句话结论

RSA 使用 `e=3`，且自造填充把某个素因子线性嵌进明文：`c ≡ (M·2^k + 777·p + 666)³ (mod n)`，`n=p·q`。把密文乘 `q³` 后，`777·p·q = 777n ≡ 0 (mod n)`，含 p 的填充项被消掉，得到 `q³·[(M·2^k+666)³ − c] ≡ 0 (mod n)`，于是 `M` 是多项式 `(2^k·x+666)³ − c` 在未知因子 p 下的一个小根；当 M 只有 160 bit 时，用 Coppersmith（`beta` 按 |p|/|n| 设置）即可恢复 M，无需分解 n、无需知道 p。

## 原理

- **自造填充结构**：`m_full = M·2^k + 777·p + 666`（k 为填充字节长度），`c = m_full³ mod n`，`n = p·q`。填充里含 `777·p`，本意可能是让填充依赖私钥因子，但 p 与 n 共享因子，反而制造了模 p 的同余漏洞。
- **乘 q³ 消去 p 项**：`c·q³ ≡ (M·2^k·q + 777·p·q + 666·q)³ (mod n)`。因为 `p·q = n ≡ 0 (mod n)`，中间项消失：
  `c·q³ ≡ (M·2^k·q + 666·q)³ = q³·(M·2^k+666)³ (mod n)`。
- **推出模 p 的根**：移项得 `q³·[(M·2^k+666)³ − c] ≡ 0 (mod n)`。n=p·q 且 gcd(q³,p)=1，因此 `p | (M·2^k+666)³ − c`，即 M 是 `f(x) = (2^k·x+666)³ − c` 模 p 的根。注意严格说是模 p（未知因子），不是模 n；原文写“mod n”是简化表述。
- **为什么 Coppersmith 能解**：M 是 20 字节 flag（约 160 bit），远小于 p（1024 bit）与 n（1536 bit）。一元 Coppersmith 可在模 n 的未知因子 `b ≥ n^β` 下求小根，根界随 β、次数变化；原文取 `beta=0.45`、`X=2^160` 成功恢复，说明参数留有工程余量（β 取小于真实 |p|/|n|≈0.67 的值仍可命中）。
- **q<p 的作用**：因为 pad 用的是较大的 p，`777·p+666` 与 M·2^k 同量级或更大，直接开立方不可行；必须靠乘 q³ 把 p 消成 n 的倍数。若填充写成 `777·q+666`，则对称地乘 p³、求模 q 的小根。
- **为什么低指数是前提**：e=3 时乘 q³ 后多项式次数仍是 3；若 e 较大，Coppersmith 可解根界迅速变小，且放大因子变为 q^e。

## 触发条件

- RSA `e` 很小（此处 e=3），明文/flag 不长（本例 20 字节、160 bit），满足小根条件。
- 填充为 `a·p + b` 形式：含某个素因子的已知倍数加已知常数，且 `k`（填充长度/位移）已知。
- 攻击者拿到 `n、e、c`（以及 `len` 等参数），无需 n 的分解。
- 能运行 Sage `small_roots` 或等价 Coppersmith 实现。

## 利用步骤

1. 从题面确认密文关系 `c = (M·2^k + A·p + B)^e mod n`，记录常数 A、B、位移 k、指数 e。
2. 在模 n 下构造多项式 `f(x) = (2^k·x + B)^e − c`；本例 `e=3, B=666`，即 `(2^(8·len)·x + 666)^3 − c`。
3. 将 f 化为首一多项式（乘以首项系数的逆），在 `PolynomialRing(Zmod(n))` 上调用 `small_roots(X=2^160, beta=0.45)`（X 取 M 的位宽上界，beta 取小于 |p|/|n| 的值）。
4. 对返回的根 `r` 验证 `(2^k·r+B)^3 % n == c` 或按题面关系回代；`long_to_bytes(r)` 得到 flag。
5. 若 beta 失败，尝试接近 |p|/|n| 的 beta（如 0.6/0.67）或增大格参数/提高 X 精度；若根不唯一，用 flag 格式筛选。

## PoC

```python
# Sage
c, e, n, length = ...
R.<x> = PolynomialRing(Zmod(n))
f = (2^(8*length)*x + 666)^3 - c
f = f.monic()
res = f.small_roots(X=2^160, beta=0.45)
print(res)
# 回代验证
r = int(res[0])
assert (2^(8*length)*r + 666)^3 % n == c
print(long_to_bytes(r))   # 20 字节明文
```

## 变体与关联

- 填充常数换成 `a·p + b`、指数换成 e=5/7 时，思路相同：两边乘 `q^e`，用 `(a·p·q) ≡ 0 (mod n)` 消项，再对模 p 的小根做 Coppersmith；次数越高可解根界越小。
- 若填充是公开仿射式 `a·M + b`（不含素因子），直接按已知前后缀/仿射填充 Coppersmith 处理，见 [[crypto-rsa-affine-padding-cube-known-prefix-coppersmith]]。
- 若填充直接泄露 `p` 的幂或 `p` 的仿射表达式，可先用 gcd 分解 n，见 [[crypto-rsa-affine-in-p-hint-power-gcd-factor]]；本条的不同点是 p 项被乘进明文三次方，需用模因子的 Coppersmith 而不是 gcd。
- 与标准 PKCS#1 v1.5/OAEP 的差别：标准填充随机化且不对攻击者暴露素因子结构；这里填充系数依赖 p，等价于把“模 p 的明文关系”泄露给攻击者。

## 检测与防御

- 使用标准随机化填充（OAEP 或至少 PKCS#1 v1.5），不要自造“含私钥因子”的填充；填充函数绝不能引用 p、q 或其倍数。
- 低指数 e=3 必须配合完整随机化填充；仅靠把明文变长/加固定常数不构成安全填充。
- 审计：加密实现中出现 `a·p + b`、`a·q + b` 形式的填充即视为严重缺陷；可用本文回代关系检查密文是否满足 `(2^k·x+B)^e ≡ c (mod p)` 的小根结构。
