---
id: ctf-crypto-autokey-xor-stream-md5-prefix-known-tail-backward-recovery
title: 自反馈密钥流（autokey）XOR 流密码恢复：密钥流 = 未知串 md5 前缀（32 字节）+ 已加密明文本身，c[i]=p[i]^p[i-32]，已知明文尾部按 32 步长向后递推还原全文
type: scenario
domain: ctf
path: ctf/crypto
technique: autokey-xor-keystream-md5-prefix-known-tail-backward-recovery
tags:
- ctf
- crypto
- stream-cipher
- xor
- autokey
- known-plaintext
- md5
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1422
  verified_at: '2026-12-20T11:52:28+08:00'
  notes: 已对照原文核对：md5 32 字节前缀 + 明文自反馈 autokey 密钥流、c[i]=p[i]^p[i-32]、已知明文末 65 字节按 32 步长向后递推均与原文一致；未本机复跑
url: /docs/ctf/crypto/ctf-crypto-autokey-xor-stream-md5-prefix-known-tail-backward-recovery/
draft: false
kb_aliases:
- 自反馈密钥流
- autokey 流密码
- 密钥流延长 autokey
- md5 前缀流密码
- 已知明文尾部恢复
- c[i]=p[i]^p[i-32]
---

## 一句话结论

当流密码的密钥流是"未知串的 md5（前 32 字节）+ 每加密一个明文字节就把它追加到密钥流尾部"的自反馈（autokey）结构时，从第 32 字节起 `c[i] = p[i] ^ p[i-32]`；只要已知明文末尾一段（原文给了最后 65 字节），就能以 32 字节为步长向后递推 `p[i-32] = c[i] ^ p[i]`，把整段明文逐轮还原，全程不需要 md5 的原像。

## 原理

- **加密结构**：原文加密脚本中密钥是某未知串的 md5（32 字节），先用它异或明文前 32 字节；此后**每加密一个明文字节，就把该明文字节追加到密钥末尾**，去加密"后面第 32 个"明文字节。等价于整条密钥流 `K = md5(x) || p[0 : len(p)-32]`，即：
  - `i < 32`：`c[i] = p[i] ^ md5(x)[i]`
  - `i ≥ 32`：`c[i] = p[i] ^ p[i-32]`
- **为什么可破**：`i ≥ 32` 段密钥流完全由明文自身决定（滞后 32 的差分），攻击者不需要知道 md5(x)；已知任意一段明文就能沿差分链向两侧延伸。
- **向后递推**：已知明文尾部 `p[L-65 : L]` 时，对 `i ∈ [L-65, L)` 计算 `p[i-32] = c[i] ^ p[i]` 得到前 32 字节；新得到的 32 字节又可作为下一轮已知段，重复到覆盖到第 32 字节（i=32 起）；若需前 32 字节明文，只有 md5 前缀段不可递推（除非 md5 原像可猜/已知）。
- 原文给的已知明文尾部长度 65 > 32，恰好够启动递推并多验证一段。

## 触发条件

- 加密为自反馈（autokey）XOR 流密码：密钥流前缀固定（这里是 md5 32 字节），其后逐字节取自已加密明文。
- 攻击者持有完整密文，并已知明文尾部至少 32 字节（原文 65 字节）。
- 明文编码为单字节（通常可打印 ASCII）。

## 利用步骤

1. 读加密脚本，确认 `K = md5(x) || p[0:len-32]` 的结构与滞后偏移 `d=32`（若反馈滞后为其它常数按此调整）。
2. 把已知明文尾部写入明文缓冲（索引 `L-65 .. L-1`）。
3. 令 `lo = L-65`；每轮对 `i ∈ [lo, min(lo+32, L))` 且 `i-32 ≥ 0`：`p[i-32] = c[i] ^ p[i]`；`lo -= 32`，直到 `lo ≤ 0`。
4. 拼接得到明文（前 32 字节如仍在 md5 段，直接 `c[i]^md5(x)[i]` 或用已恢复上下文推断）；按题面格式取 flag。

## PoC

按原文结构写的还原脚本（示意，未在本机跑）：

```python
c = open('encrypted', 'rb').read()      # 密文
L = len(c)
d = 32                                   # 反馈滞后 = md5 长度
known_tail = b'<<原文给定的最后 65 字节明文>>'
p = bytearray(L)
p[L-len(known_tail):] = known_tail
lo = L - len(known_tail)
max_rec = L
while lo > 0:
    for i in range(lo, min(lo + d, max_rec)):
        if i - d >= 0:
            p[i - d] = c[i] ^ p[i]
    lo = max(0, lo - d)
print(bytes(p))
```

校验：对已有段落验证 `c[i] == p[i] ^ p[i-d]`；拼接结果应为可读文本并以 flag 格式结尾。

## 变体与关联

- 变体：反馈偏移可能是任意常数 d（密钥前缀长度），按 `p[i-d] = c[i] ^ p[i]` 同法递推；前缀也可能不是 md5 而是固定 salt/随机 IV。
- 变体：只有已知前缀没有尾部时，若前缀长度 ≥ 32 且位于 i<32 段，只能解出 md5 段；要向后递推需 `p[i] = c[i] ^ p[i-32]`（正向）——同样可做，只是要求已知识别起点在 md5 之后。
- 关联：[[ctf-crypto-xor-keystream-reuse-known-plaintext]]（密钥流重用的 two-time pad）、[[ctf-crypto-single-byte-seed-recurrence-stream-cipher-bruteforce]]（种子递推流密码）、[[ctf-crypto-lfsr-known-plaintext-state-recovery]]（LFSR 状态恢复）。
- 边界：若密钥流为真正随机（前缀一次性使用且不反馈明文），已知尾部无法延伸。

## 检测与防御

- 不使用明文反馈（autokey）构造密钥流：自反馈让已知明文成为无限延伸的密钥流来源，属被淘汰的模式。
- 使用标准认证加密（AES-GCM、ChaCha20-Poly1305）并保证 nonce 唯一；密钥流只由 key+nonce 派生，不掺入明文。
- 检测（题目/审计视角）：看到加密脚本里"密钥数组随加密增长、把明文字节 push 到 key"即应想到本递推攻击。
