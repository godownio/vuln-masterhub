---
id: ctf-crypto-rsa-xor-related-message-coppersmith-short-pad
title: RSA e=5 同模两份密文 m^5 与 (m xor k)^5（k<2^40）：xor 只改低 40 位使两明文差有界，按 Coppersmith 短填充/相关消息攻击先恢复小差再解明文
type: scenario
domain: ctf
path: ctf/crypto
technique: rsa-xor-related-message-coppersmith-short-pad
tags:
- ctf
- crypto
- rsa
- coppersmith
- short-pad
- related-message
- xor
- lattice
- small-roots
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1401
  verified_at: '2026-12-20T01:19:56+08:00'
  notes: 已对照原文条件与提示核对；数学还原为标准 short-pad 未验证；未复现。
url: /docs/ctf/crypto/ctf-crypto-rsa-xor-related-message-coppersmith-short-pad/
draft: false
kb_aliases:
- m xor k 相关消息 RSA
- xor 小差值 Coppersmith short-pad
- 两个密文 差值有界 e=5 2048
- Coppersmith 短填充 m1 xor k 40bit
- RSA 相关明文 xor 低 40 位
- short pad attack xor
---

## 一句话结论

同一个模数 n 下拿到 m1^5 mod n 与 (m1 xor k)^5 mod n，且 k 只有 40 bit：因为 xor 只影响低 40 位，两份明文只差一个有界小量 δ = (m1 xor k) − m1（|δ| < 2^40）——这正是 Coppersmith 短填充/相关消息场景。把 c1 ≡ m1^5、c2 ≡ (m1+δ)^5 看成两个二元多项式，对 x 取结式消元得到关于 δ 的单变量多项式，在界 δ < n^{1/25}（2048 bit n 时约 2^81）内用 small_roots 解出 δ；再按 Franklin–Reiter 求 gcd(x^5−c1, (x+δ)^5−c2) 的一次因子还原 m1（解题者只写“参考 Coppersmith 经典文章直接出 flag”）。

## 原理

- **xor 关系的算术含义**：m1 xor k 只翻转 m1 的低 40 位（k < 2^40），高位完全相同 ⇒ m2 = m1 + δ，其中 |δ| < 2^40，远小于模数 n（2048 bit）。
- **共模相关消息**：同 n、同指数 e=5 的两份密文 c1 ≡ m1^e、c2 ≡ (m1+δ)^e (mod n)。令 f1(x) = x^e − c1、g(x) = (x+δ)^e − c2——二者在 x = m1 处同为 0（关于 δ 的两个二元多项式）。
- **Coppersmith short-pad 消元**：对 x 求结式 Res_x(f1, g) 得到一个只含 δ 的多项式（c1、c2 为已知系数）。它的根 δ 很小：当 |δ| < n^{1/e²} 时可在多项式时间内用 Coppersmith（small_roots）求出——e=5 时界为 n^{1/25} ≈ 2^{81}（2048 bit n），40 bit 的 δ 绰绰有余。
- **Franklin–Reiter 还原明文**：δ 已知后，gcd(x^e − c1, (x+δ)^e − c2) 在 Z_n[x] 上是一次多项式 → 直接给出 x = m1；把 m1 当整数解读即明文（或再校验 m1 xor k 加密等于 c2）。
- **为什么 e 不能大**：short-pad 的界是 n^{1/e²}；e 越大界越小、格维度越高。本题 n 2048 bit、e=5、k 40 bit 是特意给的可行参数。
- **原文信息边界**：只给条件（n、m1^5%n、(m1 xor k)^5%n，n 2048bit、k 40bit）与一句“Coppersmith's short-pad attack”，没有求解脚本；上式是把该场景写成标准短填充求解的还原。

## 触发条件

- 同一模数 n 下拥有两份关于相关明文的 e 次幂密文 c1、c2，e 较小（此处 e=5）；
- 两明文的差 δ 未知但有界且界远小于 n^{1/e²}（此处 xor 只动低 40 位 ⇒ |δ|<2^40）；
- n 足够大、e 小，格攻击可行；
- 已知 m1 与 m2 的关系是 xor 低 k 位（若 k 位数未知则先估上界）。

## 利用步骤

1. 由关系 m2 = m1 xor k、k < 2^40 得出 m2 = m1 + δ，|δ| < 2^40（未知小量）。
2. 建立 f(x) = x^5 − c1、g(x, δ) = (x+δ)^5 − c2（模 n）。
3. 对 x 求结式（或直接用二元 Coppersmith small_roots 在 X = 2^40、Y 上界内求 (m1, δ)）。
4. 得 δ 后求 gcd(x^5 − c1, (x+δ)^5 − c2) 得一次因子，解出 m1。
5. 校验 (m1 xor k)^5 ≡ c2 (mod n)；把 m1 转字节即明文/flag。

## PoC

无 PoC：原文未给求解脚本（仅一句“参考 Coppersmith 经典文章直接出 flag”）。最小验证思路：用 sagemath 构造 `P.<x, d> = PolynomialRing(Zmod(n))`，`f = x^5 - c1`、`g = (x+d)^5 - c2`；以结式消元后用 `small_roots` 取 d 的 40 bit 根，再对 x 做多项式 GCD。

## 变体与关联

- **Coppersmith 短填充/相关消息家族**：[[crypto-rsa-pkcs1v15-short-pad-coppersmith-franklin-reiter]]（同消息两次 PKCS#1 v1.5 填充、8 字节填充差的 short-pad）、[[crypto-rsa-franklin-reiter-affine-related-message]]（仿射相关明文多项式 GCD）、[[crypto-rsa-additive-hidden-small-e-lowbits-coppersmith-franklin-reiter]]、[[crypto-rsa-related-message-polynomial-hgcd-large-e]]。
- **变体**：两明文关系可以是加小常数、xor 低若干位、或低若干位加噪声；本质都是“差有界 < n^{1/e²}”。若 e 较大可转 Franklin–Reiter（差已知）或爆 e 的指数。
- **边界**：e=5、n 2048 bit 时短填充界约 2^81，k 必须远小于界；若 k 超过界则格攻击不可行（可转而从高位相同做部分明文已知攻击，前提是 e 足够小）。

## 检测与防御

- 同一模数不要复用于绝密消息的多次加密；RSA-2048 之上 e 别用 5 这类小指数加无随机填充的原始加密；
- 加密前用 OAEP 等随机化填充（消除两份明文的相关性）；
- 检测（CTF 外）：日志/协议中出现同一 n 下对相关明文的裸 RSA 加密（如 hash 只差一位、计数器递增）即可触发同类相关消息攻击；对导出私钥泄露后的重放式密文视为已失效。
