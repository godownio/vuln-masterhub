---
id: crypto-aes-cbc-encryption-oracle-iv-control-plaintext-forgery
title: AES-CBC 选择明文加密预言机伪造目标明文：IV 可预测/可控与弱填充约束下的密文块拼接
type: scenario
domain: crypto
path: crypto/aes
technique: aes-cbc-encryption-oracle-ciphertext-forgery
tags:
- crypto
- aes
- cbc
- chosen-plaintext
- iv
- padding
- ciphertext-forgery
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1113
  verified_at: '2026-12-13T03:47:30+08:00'
  notes: 已对照原文全文与2张CBC加解密示意图核对：15字节输入经pad_x923只追加固定0x01；首块用IV异或改写、后续块M=T_i⊕C_{i-1}⊕IV_i、末块t·0x10使弱unpad移除16字节留下48字节chal，均与原文exp的c1至c4构造、1/256命中概率与c2候选列表优化一致。卡片无比赛名/来源/作者/URL，原文未涉及组件版本，未设affected_versions
url: /docs/crypto/aes/crypto-aes-cbc-encryption-oracle-iv-control-plaintext-forgery/
draft: false
kb_aliases:
- CBC 加密预言机伪造
- IV 可控构造密文
- 15 字节填充 0x01 已知密文块
- 密文块拼接伪造解密结果
- CBC 无密钥密文构造
---

## 一句话结论

当服务端提供"攻击者选明文、返回 IV 与 CBC 密文"的加密预言机，而校验端又用攻击者提交的任意 IV 解密密文并与目标明文比较时，无需知道密钥即可伪造目标密文：首块用 IV 异或把已知解密值改成目标第一块；后续块把 `目标块 ^ 前一块密文 ^ 本次 IV` 作为待加密明文喂给预言机（前提是 IV 固定/可控/可预测），只要它满足"输入 ≤15 字节、填充末字节固定为 0x01"的约束，返回的密文块接在前一块之后即解密为目标块；最后一块只需让解密结果的末字节满足弱 unpad 的移除长度。

## 原理

- **CBC 关系**：加密 `C_i = E_K(P_i ⊕ C_{i-1})`；解密 `P_i = D_K(C_i) ⊕ C_{i-1}`（`C_0 = IV`）。
- **首块自由**：向预言机加密任意 15 字节 `P1`（填充后 `P1' = P1||0x01`），得到 `(IV1, C1)`，满足 `D(C1) ⊕ IV1 = P1'`。提交 `IV = IV1 ⊕ P1' ⊕ T1`，首块即解密为任意目标块 `T1`。
- **后续块拼接**：要 `D(C_i) ⊕ C_{i-1} = T_i`，需 `D(C_i) = T_i ⊕ C_{i-1}`。若向预言机请求加密 `M_i = T_i ⊕ C_{i-1} ⊕ IV_i`，返回 `C_i = E_K(M_i ⊕ IV_i) = E_K(T_i ⊕ C_{i-1})`，恰好满足。关键前提是**在查询之前就知道这次查询将使用的 `IV_i`**（IV 固定、客户端可控，或如 MT19937 预测）；否则无法提前算出 `M_i`。
- **填充约束**：预言机只接受 ≤15 字节明文（16 字节输入会因输出超过一块被拒绝）。X923/PKCS#7 对 15 字节输入只追加固定的 `0x01`：把 16 字节定长块 `M_i` 的前 15 字节送入，服务端补上 `0x01` 正好还原 `M_i`。因此只要 `M_i` 的 16 字节大端表示末字节为 `0x01`，返回的密文就是 `E_K(M_i ⊕ IV_i)`，无需知道密钥。
- **命中概率与候选管理**：随机块末字节为 0x01 的概率约 1/256。先把先前查询得到的一批真实密文块 `C_{i-1}` 作为候选，与"本次查询将要使用的 IV"（固定/可控/已预测）组合计算 `M_i`，命中即用；每命中一块后保留候选列表继续找下一块，而不是命中一次就放弃其余候选，从而在有限查询次数内把多块链拼齐。
- **最后一块与弱 unpad**：目标明文 48 字节（3 块）时提交 4 块密文，解密得到 64 字节，unpad 按末字节 `p` 移除 `((p-1) mod 16)+1` 字节；要留下 48 字节需移除 16 字节，即末字节 ≡0x10 (mod 16)。最后一块除末字节外的内容都会被丢弃，所以只需构造第 4 块解密为 `t·0x10`：令 `M = IV4 ⊕ C3 ⊕ (t·0x10)` 并枚举 `t`，使 `M` 的 16 字节末字节为 0x01，加密后第 4 块的解密末字节即为 `t·0x10`（如 `t=1` 时为 0x10）。弱 unpad 不校验其余填充字节，是这条路径成立的另一半原因。

## 触发条件

- 服务端提供 CBC 加密接口：攻击者选明文、返回 IV 与密文；明文长度受限（如 ≤15 字节）。
- 校验/解密端使用攻击者提交的 IV，解密结果与目标值比较；无 MAC/认证加密。
- 每次查询的 IV 在提交明文前可知：固定、客户端可控，或由可预测 PRNG 生成（本类题常配合 MT19937 预测）。
- 填充函数对 15 字节输入产生固定末字节（PKCS#7/X923 均为 `0x01`），且解密端 unpad 不严格校验其余字节。
- 仅用于授权测试与竞赛/教学环境。

## 利用步骤

1. 观察预言机返回格式 `iv||ciphertext` 与长度限制；记录若干组 `(iv, c)`（例如 156 组 15 字节明文查询），作为后续 `C_{i-1}` 候选。
2. 确认目标 `T` 与填充/unpad 规则（末字节如何决定移除长度）。
3. 首块：查询加密任意 15 字节 `P0` 得 `(IV0, C0)`；计算提交用 `IV = IV0 ⊕ (P0||0x01) ⊕ T0`。
4. 第 i 块（i=1,2...）：取"本次查询将要使用的 `IV_i`"（固定/可控/已预测），对历史候选 `C_{i-1}` 计算 `M = T_i ⊕ C_{i-1} ⊕ IV_i`；若 `M` 的 16 字节末字节为 0x01，就发送 `M[:15]` 让服务端在该 `IV_i` 下加密得 `C_i`，记录链条（`C_{i-1}` 来源）；否则换候选。
5. 末块：按弱 unpad 目标（末字节 ≡0x10）构造 `M = IV_last ⊕ C_prev ⊕ (t·0x10)`，枚举 `t` 使 `M` 末字节为 0x01，发送 `M[:15]` 加密得末块密文。
6. 提交 `IV || C1 || C2 || C3 || C4`；若未命中（候选组合不齐），继续查询扩充候选列表后重试。
7. 本地用 CBC 关系逐块验证 `D(C_i) ⊕ C_{i-1}` 的链条一致性，再提交。

## PoC

```python
def xor16(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

# oracle_enc_with_iv(m15, iv) -> c
#   服务端把 15 字节 m15 填充为 m15||0x01，再在该 IV 下 CBC 加密并返回密文块 c

# 首块：查询任意 15 字节，拿到 (IV1, C1)，满足 D(C1)^IV1 = P1||0x01
iv1, c1 = oracle_enc(b"A" * 15)
iv_submit = xor16(xor16(iv1, b"A" * 15 + b"\x01"), T[:16])   # 提交后首块解密为 T[:16]
chain = [c1]

# 中间块：本次查询的 IV 必须在提交明文前已知（固定/可控/已预测）
for i in range(1, 3):
    iv_now = iv_list[current_query_index]        # 预测/已知的下一次查询 IV
    for prev_c in c_candidates:                  # 历史查询得到的真实密文块
        M = xor16(xor16(T[16 * i:16 * i + 16], prev_c), iv_now)
        if M[15] == 0x01:                        # 前 15 字节 + 服务端补 0x01 = M
            c_i = oracle_enc_with_iv(M[:15], iv_now)
            chain.append(c_i)
            break

# 末块：t=1 时第 4 块解密为 0x00..0x10，弱 unpad 移除 16 字节
iv_last = iv_list[current_query_index]
for t in range(16):
    M = xor16(xor16(iv_last, chain[-1]), (t << 4).to_bytes(16, "big"))
    if M[15] == 0x01:
        c4 = oracle_enc_with_iv(M[:15], iv_last)
        break

payload = iv_submit + b"".join(chain) + c4
```

说明：示意代码，`oracle_enc_with_iv` 表示"让服务端在该 IV 下加密"（IV 固定/可控/已预测）；原文在 200 次查询内维护候选列表按概率命中，未在本环境复跑。

## 变体与关联

- **填充变体**：PKCS#7 与 X923 对 15 字节输入都追加 0x01，可直接套用；若接口允许 16 字节输入，则可直接加密任意块值，无需搜索；若 unpad 严格校验全部填充字节，需要构造完整合法填充。
- **预言机形态变体**：IV 固定或客户端可控时最直接；只有解密预言机时是 padding oracle/位翻转问题；IV 由可预测 PRNG 产生时先做随机数预测。
- 关联：`[[crypto-aes-cbc-known-key-constraint-plaintext-forgery]]`（已知 KEY/IV 的条件伪造）、`[[crypto-aes-cbc-padding-oracle-certificate-service]]`（padding oracle 路径）、`[[crypto-aes-ecb-block-splice-admin-cookie-forgery]]`（ECB 块拼接）、`[[crypto-prng-mt19937-backtrack-prewindow-hidden-output]]`（本类题预测 IV 的随机数侧）。
- 边界：AEAD/MAC 校验、IV 不可知且不可控不可预测、解密端严格校验填充、每次查询更换密钥时失效。

## 检测与防御

- 使用 AEAD（AES-GCM、ChaCha20-Poly1305）或对 `iv||ciphertext` 做 HMAC；解密端严格校验填充；不要把"选明文加密"能力暴露给不可信一方。
- 检测：同一会话大量加密查询且输入均为 15 字节、末字节 0x01；随后提交的 IV 与查询返回值不同；提交密文的块可在历史响应中找到对应。
- 协议设计：IV 由服务端生成并绑定会话，校验端不接受客户端自带 IV；对解密接口做频率限制与完整性校验。
