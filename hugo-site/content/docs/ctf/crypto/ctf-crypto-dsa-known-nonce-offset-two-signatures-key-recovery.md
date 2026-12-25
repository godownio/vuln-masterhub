---
id: ctf-crypto-dsa-known-nonce-offset-two-signatures-key-recovery
title: DSA 两次签名 nonce 差已知：联立签名方程代数解出 k1 与私钥 x（无需格）
type: scenario
domain: ctf
path: ctf/crypto
technique: dsa-known-nonce-difference-algebraic-key-recovery
tags:
- ctf
- crypto
- dsa
- nonce
- key-recovery
- algebra
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1060
  verified_at: '2026-12-11T03:04:29+08:00'
  notes: 已对照原文通读并完整数值复现：Wiener恢复200位d1得ink=261641，卡片一般公式与原文解出同一x，两签名方程均成立，AES-ECB解出明文；修正失效wiki链接为crypto-rsa-wiener-small-private-exponent-large-e
url: /docs/ctf/crypto/ctf-crypto-dsa-known-nonce-offset-two-signatures-key-recovery/
draft: false
kb_aliases:
- DSA nonce 已知差
- k2 = k1 + ink
- RSA_and_DSA
- DSA 私钥恢复
- 联立签名方程
---

## 一句话结论

同一 DSA 私钥、两次签名的 nonce 满足 `k2 = k1 + ink` 且差值 ink 已知（例如从同题 RSA 部分恢复）时，把两个签名方程 `s_i·k_i ≡ h_i + x·r_i (mod q)` 联立消去 k1，可直接代数解出私钥 `x = [h2·s1 - h1·s2 - ink·s1·s2]·(r1·s2 - r2·s1)⁻¹ mod q`，再用 `k1 = (h1 + x·r1)·s1⁻¹ mod q` 验证；无需格攻击。

## 原理

- DSA 签名方程：`s = k⁻¹(h + x·r) mod q`，即 `s·k ≡ h + x·r (mod q)`。
- 两次签名（同一私钥 x，消息哈希 h1、h2，nonce k1、k1+ink）：
  `s1·k1 ≡ h1 + x·r1`
  `s2·(k1+ink) ≡ h2 + x·r2`
- 第一式乘 s2、第二式乘 s1 后相减，消去 k1·s1·s2：
  `ink·s1·s2 ≡ h2·s1 - h1·s2 + x·(r2·s1 - r1·s2) (mod q)`
  移项得 `x = [h2·s1 - h1·s2 - ink·s1·s2]·(r1·s2 - r2·s1)⁻¹ mod q`。
- 同消息特例 `h1=h2=h`：`x = [h(s1-s2) - ink·s1·s2]·(r1·s2 - r2·s1)⁻¹ mod q`。
- 为什么不需要格：nonce 间的关系是已知常数（差），两个方程恰好两个未知量（x、k1），线性可解；未知线性关系（k_i = A_i·k0+B_i）才需要 LLL。

## 触发条件

- 同一私钥对两条已知消息签名，nonce 差 `ink` 已知（题目给出，或由同题 RSA/其他部分恢复）。
- 模数 q、生成元、公钥 y 已知；能计算模逆。
- 签名方程与哈希方式符合标准 DSA（注意哈希字节序、r 是否取 mod q）。

## 利用步骤

1. 收集两次签名 `(r1,s1)、(r2,s2)`，计算 `h_i`（如 `int(sha256(msg).hexdigest(),16)`）。
2. 按公式求 `x = (h2*s1 - h1*s2 - ink*s1*s2) * (r1*s2 - r2*s1)⁻¹ mod q`。
3. 求 `k1 = (h1 + x*r1) * s1⁻¹ mod q`，回代两式验证。
4. 用 x 派生后续密钥（示例：`sha1(str(x))[:16]` 解 AES-ECB）或伪造签名。

## PoC

```python
from hashlib import sha256

h1 = int(sha256(m1).digest().hex(), 16)
h2 = int(sha256(m2).digest().hex(), 16)
x = (h2 * s1 - h1 * s2 - ink * s1 * s2) * pow(r1 * s2 - r2 * s1, -1, q) % q
k1 = (h1 + x * r1) * pow(s1, -1, q) % q
assert (k1 * s1 - h1 - x * r1) % q == 0
assert ((k1 + ink) * s2 - h2 - x * r2) % q == 0
print(x)   # 私钥；示例用 sha1(str(x))[:16] 作为 AES key
```

## 变体与关联

- 变体：差值未知但可枚举（如 ink 是小素数）时外层爆破 ink，每个候选用公式解 x 并验证签名方程。
- 变体：nonce 满足乘性关系 `k2 = a·k1` 时改用比值公式；平方关系 `k2=k1²` 会得到二次同余，用 Tonelli-Shanks 解。
- 关联：[[ctf-crypto-dsa-square-related-nonce-quadratic-congruence-key-recovery]]（k2=k1² 的二次同余变体）、[[ctf-crypto-dsa-linear-related-nonce-lattice-k0-forgery]]（未知线性关系需格攻击）、[[crypto-rsa-wiener-small-private-exponent-large-e]]（本例 ink 的获取来源）。
- 差异：本卡的 nonce 关系是“已知常数差”，可以直接代数消元，是线性关系格攻击的退化特例。

## 检测与防御

- DSA/ECDSA 必须使用密码学随机、互不相关的 nonce；确定性 nonce（RFC 6979）可避免此类关系。
- 不要复用或线性派生 nonce；签名实现应做 nonce 泄露自检。
- CTF 出题侧：把 nonce 差藏在其他密码学原语（如 RSA 小秘密）中是常见组合题。
