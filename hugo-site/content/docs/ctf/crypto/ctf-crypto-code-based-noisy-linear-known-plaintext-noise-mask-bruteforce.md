---
id: ctf-crypto-code-based-noisy-linear-known-plaintext-noise-mask-bruteforce
title: 带 1/3 结构化噪声的线性码加密已知明文攻击：每 3 bit 翻 1 bit，枚举 3^16 噪声掩码求逆矩阵恢复 48bit 密钥
type: scenario
domain: ctf
path: ctf/crypto
technique: code-based-linear-known-plaintext-structured-noise-bruteforce
tags:
- ctf
- crypto
- code-based
- known-plaintext
- linear-algebra
- gf2
- noise
- bruteforce
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1377
  verified_at: '2026-12-18T19:51:27+08:00'
  notes: 已对照原文与 11 张图核对：48bit key、2 字节明文三连展开 48bit、48 列×6B+6B=294B 密文、每 3bit 翻 1bit 噪声、3^16 掩码枚举+C 实现约 10 分钟、ciphertext_000/plaintext_000=16db 等均与原文及图一致；已修正误报期望（3^16/2^32≈0.01，原文卡误写 10^-5）并同步草稿。未执行 PoC；无受影响版本。
url: /docs/ctf/crypto/ctf-crypto-code-based-noisy-linear-known-plaintext-noise-mask-bruteforce/
draft: false
kb_aliases:
- 含噪线性码已知明文攻击
- 3^16 噪声掩码枚举
- 三比特重复多数表决解码
- CodeBasedEncryptionScheme
- 已知明密文对恢复 48bit 密钥
---

## 一句话结论

自定义码型加密把 48bit 密钥 `Key` 与随机 48×48 二进制矩阵 `Columns` 做矩阵乘 `Columns×Key`，异或编码后的明文，再对 48bit 结果**每 3 个比特随机翻转 1 个比特**（16 组三选一噪声）后输出；由于给出大量 (2 字节明文, 294 字节密文) 已知对，攻击者用已知明文还原出 `Columns·Key ⊕ E = C ⊕ M`，枚举 3^16 种噪声掩码 E 逐一算 `Key = Columns⁻¹×(C⊕M⊕E)`，用另外两组已知对验证筛出唯一密钥，再对 flag 密文做“每 3 bit 取多数”解码。

## 原理

- **密钥与编码**：`keygen` 用 `SystemRandom().getrandbits(48)` 得 48bit `Key`；`add_encoding(message)` 把 2 字节明文转成 16bit 整数后按位重复三次展开成长 48 的向量（`out[i*3+0..2]=b_i`），即 16 组 [b,b,b]。
- **加密**：每加密一个明文重新抽 48 个随机 48bit 向量作为矩阵 `Columns` 的列；`Y = Columns×Key`（GF(2) 上）；`Y ^= Message`；再注入噪声 `for i in range(16): y[i*3 + random.randrange(3)] ^= 1`——每组 3 bit 恰好翻 1 bit；输出 `Columns` 序列化（48×6=288 字节）拼 `Y'`（6 字节）= 294=0x126 字节密文。
- **解密**：`X' = (Columns×Key) ⊕ Y'`，对每个 3bit 组做多数表决（三种情形必有两个相同）还原 16bit 明文。噪声上界就是每组 1 bit，所以多数表决总能纠回。
- **已知明文建方程**：密文前 288 字节直接给出 `Columns`（48 列→48×48 二进制矩阵 M），后 6 字节给 `Y'`。设明文对应的编码向量为 `M_msg`，则 `Y' = M·Key ⊕ M_msg ⊕ E`，其中 E 是 16 组“每组恰有一个 1”的 48bit 噪声向量。
- **无噪声时**直接 `Key = M⁻¹·(Y'⊕M_msg)`（M 随机可逆，概率约 0.288，随机可逆就够）；**有噪声时**未知 E 只有 3^16 = 43,046,721 种（每组三选一），逐个回代得候选 Key，再用 1–2 组其它已知明密文对验证：错误 Key 解出 2 字节明文的概率约 2^-16，两组都碰上的概率约 2^-32，3^16≈4.3×10^7 个候选里误报期望约 3^16/2^32≈0.01（约 10^-2 个）。
- **为什么可用 C 在 ~10 分钟内跑完**：每组噪声只影响一个三连块，候选 Key 的计算就是 48×48 GF(2) 矩阵乘一个向量（位运算可用 64bit 整数一次算完），3^16 次乘加完全可承受。
- **原文技巧**：主已知对取 flag 开头两个字母（flag 前缀已知）的密文块，验证对用题目给出的明文/密文对（如 plaintext_000=16db 对应 ciphertext_000）。恢复 Key 后对全部 flag_XX 密文块逐个 `decode(majority(M·Key ⊕ Y'))` 拼回 flag。
- **立住的前提**：噪声结构必须恰好是“每 3 bit 翻 1 bit”（噪声位置独立、数量等于组数）；若噪声位数更多或位置不结构化，3^16 枚举就不成立。

## 触发条件

- 加密是 GF(2) 上线性映射 `Y = M·Key ⊕ encode(msg)`，矩阵 M 随密文一并输出（或已知）。
- 给出足够多已知明文/密文对（或已知明文前缀，如 flag 格式）。
- 噪声是结构化、可枚举的少量比特（本例 16 组三选一 → 3^16）。
- 解密可用多数表决纠错（每 bit 重复 3 次），即噪声强度在编码纠错能力内。

## 利用步骤

1. 读 challenge.py / generate.py：确认 `Key` 48bit、明文按位三连展开 48bit、密文 = 48 列（288 字节）+ Y'（6 字节）、每组 3bit 翻 1bit。
2. 从任一密文拆出 48 列构造 48×48 的 GF(2) 矩阵 M（每 6 字节一列），取最后 6 字节得 Y'；把对应 2 字节明文按三连展开成编码向量 `M_msg`。
3. 计算 `T = Y' ⊕ M_msg`；对 3^16 个每组选一位的掩码 E（三进制计数器），算 `Key = M⁻¹·(T⊕E)`（预先对 M 求逆或每候选解一次）。
4. 用另 1–2 组已知明密文对验证候选：`decode_majority(M'·Key ⊕ Y'')` 是否等于已知明文；通过即得 Key（原文用两组，耗时约 10 分钟）。
5. 对每个 flag 密文块：拆 M_j 与 Y'_j，算 `X' = M_j·Key ⊕ Y'_j`，三连块多数表决 → 2 字节明文；拼起来即 flag。

## PoC

最小化伪代码（GF(2) 语义，按原文 C 实现改写）：

```python
# M: 48x48 GF(2) 矩阵（列 = 密文前 288 字节按 6 字节一列拆出）
# T = Y' ^ encode(已知明文)  (48bit，按组 [b,b,b] 编码)
# 枚举 E：16 组、每组 3 选 1 位 → 3**16 种
for code in range(3**16):
    E = mask_from_base3(code)           # 每个三连块恰好 1 个 1
    key = gf2_matvec(M_inv, T ^ E)      # Key = Columns^-1 × (C ⊕ M ⊕ E)
    if verify(key):                     # 解 ciphertext_001/ciphertext_000 与已知明文比对
        decrypt_flag(key); break        # X' = M·key ⊕ Y' → 每 3 bit 取多数
```

原文核心公式（图）：`(Columns×Key) ⊕ M = C`、`Key = Columns⁻¹×(C⊕M)`；含噪时 `C⊕M` 还需再异或 E。

## 变体与关联

- 关联：[[ctf-crypto-sparse-error-linear-system-nullspace-enumeration]]（同为“线性系统 + 稀疏/结构化噪声枚举”，那张卡是过定系统用校验矩阵定位 4 个稀疏错误，本卡是方阵逆 + 每三连块 1 错的确定性枚举）。
- 关联：[[ctf-crypto-deformed-shamir-linear-share-rank-deficiency-kernel-elimination]]、[[ctf-crypto-dilithium-like-exact-t-as-linear-system-secret-recovery]]（GF(p) 上线性方程组恢复密钥的其它 CTF 场景）。
- 变体：若每组翻转位数 >1 且仍是确定性结构，枚举量随每组选法数指数增长（3^k），需转用纠错码/信息集解码类方法；若噪声按位独立（无每组约束），则变成 LPN 型问题。
- 变体：明文编码若只是重复 3 次，攻击端无需解密 oracle——知道编码结构即可直接对任一密文做多数表决（有 Key 时）。

## 检测与防御

- 密码设计：不能把密钥隐藏在线性变换 + 可由密文公开的随机矩阵里；“矩阵随密文一起给、密钥只做线性乘”对已知明文毫无抵抗力（应使用标准 AEAD/公钥方案）。
- 噪声若只为“每 3 bit 翻 1 bit”的确定性少量位，等价于有限枚举空间，不构成密码学安全；噪声应不可枚举（哈希派生）或采用成熟的 LWE/码密码参数（如 McEliece 的选定参数）。
- 审计/检测信号：密文里直接携带加密矩阵（如 294 字节中 288 字节为 48 列）、`random.randrange(3)` 形式的三选一翻转、明文按位三连展开的重复编码。
