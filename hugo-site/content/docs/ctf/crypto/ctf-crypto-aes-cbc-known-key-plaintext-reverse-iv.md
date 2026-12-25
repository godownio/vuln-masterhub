---
id: ctf-crypto-aes-cbc-known-key-plaintext-reverse-iv
title: AES-CBC 已知密钥与完整明文逆推 IV：C_{i-1}=D_K(C_i)⊕P_i 逐块反推，IV 即 flag；key 由 hint 与重复 hex 前缀 XOR 恢复
type: scenario
domain: ctf
path: ctf/crypto
technique: aes-cbc-known-key-plaintext-reverse-iv-recovery
tags:
- ctf
- crypto
- aes
- cbc
- iv-recovery
- known-plaintext
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-20'
verification:
  verified_by: verifier-V967
  verified_at: '2026-11-20T07:15:05+08:00'
  notes: 该题无图片，按原文代码实算复现：tmp^hint 得 key=b'flag{welcomeyou}'（16字节），明文 64 字节=4 块，从 C_n=3c976c92aff4095a23e885b195077b66 逐块 D_K(C_i)⊕P_i 逆推，得 IV=b'aEs_1s_SO0o_e4sY'，flag=flag{aEs_1s_SO0o_e4sY}，与卡一致。修正：原文 tmp 是 key 与重复前缀异或后的整数、并非 key 本身，卡内已改正并注明实算 key。dedup 与 ctf-crypto-aes-cbc-prefix-padding-key-xor-hint（已知前缀+爆破恢复 key）及 constraint-plaintext-forgery（加密方向构造）均为 related 不同链。未设 affected_versions。已复现（IV 恢复脚本）。
url: /docs/ctf/crypto/ctf-crypto-aes-cbc-known-key-plaintext-reverse-iv/
draft: false
kb_aliases:
- AES-CBC 逆推 IV
- 已知明文恢复 IV
- CBC IV 即 flag
- hint 重复 hex 恢复 key
---

## 一句话结论

AES-CBC 中 `C_{i-1} = D_K(C_i) ⊕ P_i`（C_0 为 IV）；因此当 AES 密钥与全部明文已知时，从最后一个密文块开始逐块向前异或，就能恢复出 IV——若题目把 flag 放在 IV 里，即直接得到 flag。本例中 key 还可由 `hint` 与 key 前 4 位 hex 重复 8 次异或的关系直接恢复。

## 原理

- **CBC 解密链**：加密时 `C_i = E_K(P_i ⊕ C_{i-1})`，所以解密时 `P_i = D_K(C_i) ⊕ C_{i-1}`；反过来 `C_{i-1} = D_K(C_i) ⊕ P_i`。已知 key 与所有 `P_i` 时，可以从最后一块密文开始逐块反推出前面的密文块，最终得到 IV。
- **key 恢复**：原文 `hint = int(str(hex(tmp))[2:10] * 8, 16)`，即取 tmp 十六进制前 4 个字符重复 8 次构造 32 位 hex（tmp 是 key 与该重复前缀异或后的整数，并非 key 本身）；`key = long_to_bytes(tmp ^ hint)` 还原 16 字节 AES key（按原文数值实算 key = `flag{welcomeyou}`）。
- **为什么成立**：CBC 的链式结构让每个明文块只通过前一块密文（或 IV）与前缀关联；只要明文没有未知部分，整条链可逆，IV 被完全确定，不具备密钥保密性。
- **适用边界**：需要完整 16 字节对齐的已知明文（末尾不足一块按题目填充规则处理）；明文块未知时只能恢复对应位置之前的链值。

## 触发条件

- 使用 AES-CBC；能拿到密钥（或可恢复的 hint）与全部/足够的明文。
- 题目把敏感信息（flag）放在 IV 中，或需要恢复 IV 继续下一步。
- 已知密文块与明文分块方式（16 字节对齐）。

## 利用步骤

1. 恢复 key：按题目 hint 结构（本例首 4 位 hex 重复 8 次）与 tmp 异或得到 key。
2. 将明文按 16 字节分块，密文按块排列；从最后一块密文 C_n 开始：`C_{n-1} = AES_ECB_Decrypt(K, C_n) ⊕ P_n`。
3. 用得到的 C_{n-1} 与 P_{n-1} 继续向前，直到算出 IV。
4. IV 按题目格式（如加 `flag{}` 包装）即为 flag。

## PoC

```python
import binascii
from Crypto.Util.number import long_to_bytes
from Crypto.Util.strxor import strxor
from Crypto.Cipher import AES

tmp  = 56631233292325412205528754798133970783633216936302049893130220461139160682777
hint = int(str(hex(tmp))[2:10] * 8, 16)
key  = long_to_bytes(tmp ^ hint)

msg  = b'Welcome to this competition, I hope you can have fun today!!!!!!'
msgs = [msg[i:i+16] for i in range(0, len(msg), 16)]
msgs.reverse()
IV   = binascii.unhexlify('3c976c92aff4095a23e885b195077b66')  # 最后一块密文

def decry(key, IV, ms):
    return strxor(AES.new(key, AES.MODE_ECB).decrypt(IV), ms)

for ms in msgs:
    IV = decry(key, IV, ms)
print(b'flag{' + IV + b'}')
```

说明：循环从最后一个密文块开始，每轮用 `D_K(C_i) ⊕ P_i` 得到前一块密文，最终 IV 即 flag 内容。

## 变体与关联

- [[ctf-crypto-aes-cbc-prefix-padding-key-xor-hint]]：同为 CBC + xor hint 的 key 恢复，但目标是爆破未知前缀后解明文，本卡是已知全部明文反推 IV。
- [[crypto-aes-cbc-known-key-constraint-plaintext-forgery]]：已知 key/IV 的构造型利用（加密方向）。
- 变体：IV 可被预测/复用导致首块明文可篡改；只知道部分明文时只能恢复部分链。

## 检测与防御

- CTF 题解技巧。真实系统：IV 不得承载秘密信息；IV 需随机且每次加密不同；不要把 key 与任何明文/结构的异或结果作为 hint 输出。
