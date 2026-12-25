---
id: ctf-crypto-feistel-two-ciphertext-xor-key-cancel-period3-recover
title: 自定义 Feistel（L'=R, R'=R^L^K）已知明文对攻击：两段密文异或消去轮密钥，差分 3 轮周期 ΔR6=ΔR0，恢复另一段明文
type: scenario
domain: ctf
path: ctf/crypto
technique: feistel-two-ciphertext-xor-key-cancel-period3-plaintext-recover
tags:
- crypto
- feistel
- known-plaintext
- xor
- key-cancellation
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1418
  verified_at: '2026-12-20T10:42:33+08:00'
  notes: 已对照原文脚本核对：round=L'=R,R'=R^L^K、7 轮、54 字节分半 27、攻击式 ss=xor(xor(a1[:27],a2[:27]),test[27:]) 与 st=xor(xor(xor(xor(a1[27:],a2[27:]),test[27:]),test[:27]),ss) 均与原文一致，差分期 ΔR6=ΔR0 推导复核成立；未复跑脚本。
url: /docs/ctf/crypto/ctf-crypto-feistel-two-ciphertext-xor-key-cancel-period3-recover/
draft: false
kb_aliases:
- Feistel 两密文异或消去密钥
- 已知明文恢复另一段明文
- Feistel 差分 3 周期
- 自定义 Feistel 已知明文攻击
---

## 一句话结论

题目用 7 轮自定义 Feistel 对 54 字节消息加密（轮函数 `L'=R`、`R'=R^L^K_i`，轮密钥随机且未知），给出两段同密钥密文 `C1=feistel_enc(test,K)`、`C2=feistel_enc(m,K)` 和一段已知明文 `test`；因为轮密钥只以 XOR 参与，`C1^C2` 会把密钥消掉，而该结构的差分满足 3 轮周期（`ΔR6=ΔR0`），仅用 `C1`、`C2` 与 `test` 即可直接算出 `m`：`m_R = C1_L ^ C2_L ^ test_R`，`m_L = C1_R ^ C2_R ^ test_R ^ test_L ^ m_R`。

## 原理

- **轮函数**：`round(L||R, K)` 输出 `R || (R ^ L ^ K)`（每半 27 字节，共 54 字节），即 `L_i = R_{i-1}`，`R_i = R_{i-1} ^ L_{i-1} ^ K_i`；加密为 7 轮，密文 `C = (L_7, R_7)`。
- **密钥在差分中消去**：两条消息用同一组 `K_i`，把两轮输出异或，`K_i` 两次出现相互抵消，差分只由明文和轮函数线性部分决定：`ΔR_i = ΔR_{i-1} ^ ΔL_{i-1} = ΔR_{i-1} ^ ΔR_{i-2}`。
- **3 轮周期**：由上式递推：`ΔR_2 = ΔL_0`、`ΔR_3 = ΔR_0`、`ΔR_5 = ΔL_0`、`ΔR_6 = ΔR_0`（周期 3）。而 `C_L = L_7 = R_6`，所以 `C1_L ^ C2_L = ΔR_6 = ΔR_0`，已知 `test_R` 即得 `m_R = test_R ^ ΔR_0`。
- **左半**：`ΔR_7 = ΔR_6 ^ ΔR_5 = ΔR_0 ^ ΔL_0`，所以 `ΔL_0 = (C1_R ^ C2_R) ^ (C1_L ^ C2_L)`，`m_L = test_L ^ ΔL_0`（等价于原文的一行式）。
- **为什么不用恢复密钥**：算法完全不依赖 `K_i`，只要求两份密文用同一密钥且其中一份明文已知（known-plaintext）。
- 原文作者概括为“密文与密文异或消去密钥，再异或明文得到另一段明文”；本卡把其中的线性差分推导补全。

## 触发条件

- 使用同组密钥加密了两段消息，且可同时获得两段密文。
- 至少一段消息明文已知（题面固定格式如 `flag{...}` 足够长也可 crib 扩展）。
- 轮函数对密钥是线性（XOR/加法）参与，且轮数使差分周期与轮结构对齐（本例 7 轮下 `ΔR6=ΔR0`）。

## 利用步骤

1. 读加密/解密函数：`round` 为 `R || (R ^ L ^ K)`，共 7 轮，54 字节分左右 27 字节。
2. 确认两次加密 `feistel_enc(test,K)`、`feistel_enc(m,K)` 使用同一随机密钥组 K 且已知 `test`。
3. 按公式恢复：`m_R = C1[:27] ^ C2[:27] ^ test[27:]`；`m_L = C1[27:] ^ C2[27:] ^ test[27:] ^ test[:27] ^ m_R`。
4. 拼出 `m = m_L + m_R`（尾部可能含随机填充）。

## PoC

原文加密与攻击脚本（关键部分）：

```python
import os
def xor(a,b):
    return ''.join(chr(ord(x)^ord(y)) for x,y in zip(a,b))

def round(M,K):
    L=M[0:27]; R=M[27:54]
    return R + xor(xor(R,L),K)          # L'=R, R'=R^L^K

def feistel_enc(m,K):
    for i in K: m = round(m,i)
    return m

K = [os.urandom(27) for _ in range(7)]
m = open("flag","rb").read(); m += os.urandom(54-len(m))
test = os.urandom(54)
print test.encode("hex")
print feistel_enc(test,K).encode("hex")
print feistel_enc(m,K).encode("hex")

# 攻击：只有 test、C1（feistel_enc(test,K)）、C2（feistel_enc(m,K)）
a1 = a1.decode("hex"); a2 = a2.decode("hex"); test = test.decode("hex")
ss = xor(xor(a1[:27], a2[:27]), test[27:])                                  # m 的右半
st = xor(xor(xor(xor(a1[27:], a2[27:]), test[27:]), test[:27]), ss)          # m 的左半
print st + ss
```

## 变体与关联

- 关联 [[ctf-crypto-xor-keystream-reuse-known-plaintext]]（two-time pad：同密钥流两密文异或消去密钥流；同属“两密文异或去密钥 + 已知明文”思想，但本卡是 Feistel 轮结构 + 差分周期）。
- 关联其它 Feistel 攻击卡：[[ctf-crypto-mini-pure-feistel-interpolation-attack]]、[[ctf-crypto-feistel-gf2-16-cubic-rank-drop-key-recovery]]、[[ctf-reverse-custom-feistel-20round-dword-key-rotation-inverse]]。
- 变体：轮数不同则周期起点不同，先按 `ΔR_i = ΔR_{i-1} ^ ΔR_{i-2}` 列出周期表找到与 `C_L` 对应的差分轮；轮函数若是 `R' = R ^ F(L,K)`（非线性）此招失效，需要其它攻击。
- 边界：两段密文不同密钥、未知明文过短、轮函数含非线性 F 时不成立。

## 检测与防御

- 检测（解题）：看到“两段密文 + 一段明文 + 自定义 Feistel”优先在第 1 轮之外找差分周期或密钥消去关系。
- 防御（设计）：Feistel 轮函数应使用非线性 F（如 S 盒/密钥相关函数），不要仅用 XOR 线性组合；同一密钥不要重复用于可被已知明文攻击的数据。
