---
id: ctf-crypto-rsa-ot-half-sum-v-parity-secret-recovery
title: RSA-OT 恶意构造 v=(x1+x2)/2 使两路盲化密钥互为相反数：c1+c2 泄露 key⊕密文结构，按位恢复 flag^e 后以素模数 P 解 RSA
type: scenario
domain: ctf
path: ctf/crypto
technique: rsa-ot-malicious-v-reciprocal-keys-parity-recovery
tags:
- ctf
- crypto
- rsa
- oblivious-transfer
- chosen-input
- parity
- xor
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1030
  verified_at: '2026-12-10T06:21:14+08:00'
  notes: 已对照原文（zer0pts 2022 OK）核对：v=(x1+x2)/2、k1=-k2、c1+c2=key+C、C=key xor M、按位恢复 M 后以 phi=P-1 解 RSA 均与原文/exp 一致；z3 PoC 为等价重构（原文用 15 组会话均值-掩码法），未实际运行 PoC 验证
url: /docs/ctf/crypto/ctf-crypto-rsa-ot-half-sum-v-parity-secret-recovery/
draft: false
kb_aliases:
- Oblivious Transfer 恶意接收方攻击
- OT 自选 v 攻击
- v=(x1+x2)/2 构造
- c1+c2 泄露两秘密之和
- 奇偶性逐位恢复 M
---

## 一句话结论

RSA 版 1-out-of-2 OT 中接收方可任意指定 `v`：取 `v ≡ (x1+x2)·2⁻¹ (mod n)` 时 `v−x1 ≡ −(v−x2)`，d 为奇数使 `k1 ≡ −k2`，于是 `c1+c2 ≡ key+C (mod n)`——"二选一"被合成一个可观测的和；配合 `C=key⊕M` 得到 `c1+c2 = M+2·(key&~M)`，多会话下按位恢复 `M=flag^e mod P`，再按素模数 P 的 `φ=P−1` 解 RSA 得 flag。

## 原理

- 标准 OT-RSA 流程：A 持 `m0,m1`，公布 `n,e` 与随机 `x0,x1`；B 选 `b` 和随机 `k`，发 `v=(x_b+k^e) mod n`；A 回 `c_i=(m_i+(v−x_i)^d) mod n`，B 用 `m_b=(c_b−k) mod n` 解出所选消息，另一条因不知道 `(v−x_{1−b})^d` 而不可得。
- 协议安全性的隐含前提是"v 必须是某个 `x_b` 加 `k^e`"；当接收方可自由给出 v 时，`(v−x_i)^d` 对两路就成为攻击者可塑性构造的量。
- 取 `v=(x1+x2)/2 mod n`：`v−x1 ≡ −(v−x2) (mod n)`。e=65537 为奇数且 `e·d≡1 (mod φ)`（φ 为偶数），故 d 为奇数，`(−1)^d=−1`，因此 `k1 ≡ −k2 (mod n)`。
- 于是 `c1+c2 ≡ (k1+k2)+key+C ≡ key+C (mod n)`。key<n、`M=flag^e mod P<2^1000`，真值 `S=key+C` 落在 [0,2n) 内，用至多一次 ±n 即可从 `c1+c2` 还原 S。
- 由 XOR 恒等式 `a+(a⊕b)=b+2(a&~b)`，有 `S = M + 2·(key&~M)`。每个会话 key 重新随机，得到若干约束 `S_i = M+2z_i`、`z_i&M=0`：`S_i` 与 M 同奇偶，且 `(S_i−M)/2` 在 M 为 1 的位上必须为 0。样本足够时（该题 15 组）这些约束可逐位把 1024 位的 M 唯一确定。
- M 得到后 `flag = M^{e^{-1} mod (P−1)} mod P`：此处模数是素数 P 而非 RSA 合数，`φ(P)=P−1`，等价于单模数 RSA 解密。

## 触发条件

- 服务端实现 RSA-OT 并接受攻击者任意的 v，不校验 `v−x_i` 是否为 e 次幂；
- 同一会话返回的两条密文对应"一条是随机 key、一条是用 key 掩盖的秘密"这类可组合关系（`C=key⊕M`），使两秘密之和/线性组合比单独一条更有价值；
- 允许重复多次会话（该题 15 次），每次 x1、x2、key 重新生成；
- 两秘密及组合之和基本落在 [0,2n)（key<n、M≪n 时成立；若回绕需补 ±n）。

## 利用步骤

1. 连接服务器，读取 P、n、e、x1、x2。
2. 计算并发送 `v = (x1+x2)·2^{-1} mod n`。
3. 收 c1、c2，令 `x=(c1+c2) mod n`；真值 S 是 x 或 x+n，无法先验确定时对两种奇偶假设分别求解，能还原出可读 flag 的假设为真。
4. 重复 2–3 收集 ≥15 组 S，按 `S_i=M+2z_i, z_i&M=0` 的约束系统求解 M。
5. `flag = pow(M, inverse(e, P−1), P)` 转字节。

## PoC

```python
# 依赖 z3；Ss 为多轮会话的 (c1+c2)%n 按正确奇偶补齐后的候选集
from z3 import BitVec, BitVecVal, Solver, ULT, sat

def recover_M(Ss, bits=1026):
    M = BitVec('M', bits)
    s = Solver()
    s.add(ULT(M, BitVecVal(1 << 1000, bits)))
    for i, S in enumerate(Ss):
        z = BitVec(f'z{i}', bits)
        s.add(2 * z + M == BitVecVal(S, bits))  # S = M + 2z，无溢出
        s.add(z & M == 0)                       # z = key & ~M
    assert s.check() == sat
    return s.model()[M].as_long()

# v = (x1 + x2) * pow(2, -1, n) % n   # 发送 v 后每轮收 c1,c2
# 奇偶两种假设各解一次 recover_M，取能解出可读 flag 的
M = recover_M(Ss)
flag = pow(M, pow(e, -1, P - 1), P).to_bytes(64, 'big')
```

## 变体与关联

- 比例变体：把 `k1+k2=0` 推广为 `k1=a·k2`（构造 `v=(a^e·x2−x1)/(a^e−1) mod n`），可暴露任意线性组合 `secret_1−a·secret_2`，配合 Coppersmith 分解模数，见 ctf-crypto-rsa-ot-linear-relation-v-coppersmith-factor。
- 一般化：接收方选 v 使 `(v−x_i)^d` 之间存在已知线性关系，OT 即退化为秘密线性组合的预言机；比例系数可自选。
- 关联"单模数 RSA"技巧：模数为素数 P 时直接用 `e^{-1} mod P−1` 解密，无需分解。

## 检测与防御

- 协议侧：OT 发送方须校验 `v−x_i` 为 e 次幂/合法群元素，或直接改用对恶意接收方安全的 OT 构造（如基于 DH 的 OT、带零知识证明的 OT）；教科书 RSA-OT 本身不抵抗恶意接收方。
- 设计侧：不要把可由 XOR/加法组合出有意义结果的秘密（key 与 key⊕M）放进同一次 OT；关键秘密先加独立随机盲化再作为 OT 消息。
- 监测：同一客户端高频重复 OT 握手（重复利用同一问题结构逐次收集方程）是恶意接收方的信号，可按连接限次并每次更换参数。
