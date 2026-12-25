---
id: ctf-crypto-rsa-ot-linear-relation-v-coppersmith-factor
title: RSA-OT 恶意构造 v 使两路盲化密钥成任意已知比例 a=−2^256：c1−a·c2 泄露 p+2^256·q 的 768 位部分位，Coppersmith 小根分解 n=pqr 并解 RSA
type: scenario
domain: ctf
path: ctf/crypto
technique: rsa-ot-linear-relation-v-coppersmith-factor
tags:
- ctf
- crypto
- rsa
- oblivious-transfer
- chosen-input
- coppersmith
- partial-bits
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1030
  verified_at: '2026-12-10T06:21:16+08:00'
  notes: 已对照原文核对：v=(a^e*x2-x1)/(a^e-1)、a=-2^256、hint=p+2^256q、q_h/s/p_l 切分、Coppersmith 多项式与 p=x*2^256+p_l、q=(hint-p)/2^256、r=n/pq 均与原文 exp 一致；PoC 未实际运行
url: /docs/ctf/crypto/ctf-crypto-rsa-ot-linear-relation-v-coppersmith-factor/
draft: false
kb_aliases:
- Oblivious Transfer 比例线性构造
- (v−x1)^d = a·(v−x2)^d
- OT 1-of-3 恶意接收方
- 线性组合泄露分解 n
---

## 一句话结论

RSA-OT 的 v 可被接收方构造成 `(v−x1)^d = a·(v−x2)^d`（取 `v=(a^e·x2−x1)·(a^e−1)^{-1} mod N`，比例 a 任选），使 `c1−a·c2 ≡ secret_1−a·secret_2 (mod N)` 泄露两路秘密的任意线性组合；取 `a=−2^256` 时 `hint=p+2^256·q` 恰为 768 位的"部分位"信息，用 Coppersmith 小根即可分解 `n=p·q·r`，再 RSA 解密拿到 ticket。

## 原理

- 1-out-of-3 RSA-OT：服务端持三个秘密（本题为 n=pqr 的素因子 p、q、r），公布 OT 模数 N 与随机 x1,x2,x3，收到 v 后返回 `c_i = ((v−x_i)^d + secret_i) mod N`。
- 攻击者选比例 a 与两路 i≠j，构造 v 使 `v−x_i ≡ a^e·(v−x_j) (mod N)`：解得 `v=(a^e·x_j−x_i)·(a^e−1)^{-1} mod N`。因 `e·d≡1 (mod φ(N))`，`(v−x_i)^d = (a^e(v−x_j))^d = a^{ed}·(v−x_j)^d ≡ a·(v−x_j)^d (mod N)`——两路盲化密钥被强制成已知比例 a。
- 于是 `c_i − a·c_j ≡ secret_i − a·secret_j (mod N)`：OT 退化为"任意线性组合"的预言机，a 可取任意可逆元素（a^e 与 (a^e−1)^{-1} 均可算）。
- 取 i=1、j=2（secret 为 512 位的 p、q），`a=−2^256`：`hint = c1 − a·c2 mod N = p + 2^256·q`，组合结果 768 位，恰与 N（两个 384 位素数之积，约 2^766~2^768）同量级。按 256 位切分：`q_h = hint>>512`（q 的高 256 位）、`s = (hint>>256) mod 2^256`（=p_h+q_l mod 2^256）、`p_l = hint mod 2^256`。
- 对多项式 `f(x)=(q_h·2^256+(s−x))·(x·2^256+p_l) mod n`：当 x=p_h（p 的高 256 位）时，`q_h·2^256+(s−p_h)=q`、`x·2^256+p_l=p`，故 `f(p_h)≡p·q≡0 (mod n)`；未知量 `p_h<2^256` 远小于 n^{1/2}（p 为 512 位、n 为 1536 位），满足 Coppersmith 小根条件（beta≈0.6）。解出 p_h 即得 p，`q=(hint−p)/2^256`、`r=n/(p·q)`，再按 `φ=(p−1)(q−1)(r−1)` 解 RSA 得 ticket。

## 触发条件

- 服务端实现 RSA-OT 且接收方可自由选 v，不校验 `v−x_i` 是否为 e 次幂；
- 同一次 OT 会话返回多个秘密的盲化密文（1-of-3 返回 p、q、r 三条），且秘密是待分解模数的因子/可组合量；
- 攻击者可任选比例 a，使线性组合 `secret_i−a·secret_j` 落在 [0,N) 内（不发生模回绕，否则要先补 N）；
- 秘密位数与 N 位数满足 Coppersmith 条件（被泄露的未知部分约 < N^{1/2}）；满足时单次交互即可完成。

## 利用步骤

1. 读取 OT 参数 N、x1、x2（x3 不需要）以及 RSA 背包 n、enc。
2. 取 `a=−2^256`，`ae=a^e mod N`，发送 `v=(ae·x2−x1)·(ae−1)^{-1} mod N`。
3. 收 c1、c2，计算 `hint=(c1−a·c2) mod N`。
4. 按 256 位切分出 q_h、s、p_l，构造 `f(x)=(q_h·2^256+s−x)(x·2^256+p_l)` 对 n 求小根 `x=p_h`。
5. `p=x·2^256+p_l`，验证 n%p==0；`q=(hint−p)/2^256`、`r=n/(p·q)`；`d=inverse(65537, (p−1)(q−1)(r−1))`，`ticket=pow(enc,d,n)` 提交换取 flag。

## PoC

```python
# sage；N,e,x1,x2 与 n,enc 均来自服务端
a  = -2**256 % N
ae = pow(a, 65537, N)
v  = (ae * x2 - x1) * inverse_mod(ae - 1, N) % N   # 发送 v
# 收到 c1,c2 后
hint = (c1 - a * c2) % N            # = p + 2^256*q
q_h, p_l = hint >> 512, hint % 2**256
s = (hint >> 256) % 2**256
R.<x> = PolynomialRing(Zmod(n))
f = ((q_h * 2**256 + (s - x)) * (x * 2**256 + p_l)).monic()
for xx in f.small_roots(X=2**256, beta=0.6):
    p = int(xx) * 2**256 + p_l
    if n % p == 0:
        q = (hint - p) // 2**256
        r = n // (p * q)
        d = pow(65537, -1, (p - 1) * (q - 1) * (r - 1))
        ticket = pow(enc, d, n)
```

## 变体与关联

- 取 `a=−1` 时 `c1+c2=p+q` 信息量不足，无法分解 n；把 a 取成 `−2^256` 这类"错位"系数，使 `p_h+q_l` 混入中间 256 位，才凑出可分解的部分位结构——比例 a 决定泄露哪个线性组合，可按目标秘密的位宽设计。
- 与"互为相反数"型变体（`v=(x1+x2)/2`，`c1+c2` 泄露 key+C，配合奇偶性逐位恢复）同属"恶意 v 使两路密钥线性相关"族，见 ctf-crypto-rsa-ot-half-sum-v-parity-secret-recovery。
- 与常规"已知 p 高位 1/4 的 Coppersmith 分解"本质相同，区别在于高位信息来自 OT 线性组合而非直接泄露。

## 检测与防御

- 协议侧：OT 发送方须校验 `v−x_i` 为 e 次幂/合法群元素，或改用对恶意接收方安全的 OT 构造（基于 DH、带零知识证明或 commit-then-transfer 的 OT）；教科书 RSA-OT 不防恶意接收方。
- 设计侧：不要把同一模数的不同因子放进同一次 OT 的多条消息；秘密应先与攻击者不可控的随机量结合，或改用承诺/份额方案。
- 监测：同一会话出现非常规 v 或 v 与 x_i 的异常关系时告警；每次会话更换 OT 模数并限制可用次数。
