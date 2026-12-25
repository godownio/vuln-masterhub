---
id: ctf-crypto-aes-cbc-decrypt-oracle-duplicate-block-iv-recover-custom-aes-inverse
title: AES-CBC 解密 oracle 相同块求 IV（o1⊕o2⊕b1）+ iv=Enc(K)(key) 逆推 key：魔改 AES（改 Sbox/T 表/列混合系数）还原与求逆
type: scenario
domain: ctf
path: ctf/crypto
technique: cbc-decrypt-oracle-duplicate-block-iv-recover-custom-aes-inverse
tags:
- ctf
- crypto
- aes
- cbc
- iv-recovery
- custom-sbox
- t-table
- mixcolumn
- gf2-8
- sage
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1319
  verified_at: '2026-12-16T13:42:58+08:00'
  notes: 已对照原文全文与3张截图核对：输入相同块 b1||b1 由 o1||o2 得 D(b1)=o2⊕b1、iv=o1⊕o2⊕b1 的推导，iv=encrypt(key,Ke) 逆推 key，以及魔改 AES（改 Sbox/T 表/列混合系数 (8,5,7,9)、求逆矩阵 (150,200,149,61)）的还原流程与原文一致；已用 Python 复核 GF(2^8) mod 0x11b 下 0x93*8=0xf4、*9=0x67、*7=0xd4、*5=0xe9，循环矩阵逆首行确为 (150,200,149,61)。img01 为全黑图无信息（仅水印），img02 T-table 公式示意、img03 标准 MixColumn 矩阵与卡片一致。未复测。
url: /docs/ctf/crypto/ctf-crypto-aes-cbc-decrypt-oracle-duplicate-block-iv-recover-custom-aes-inverse/
draft: false
kb_aliases:
- CBC 相同块恢复 IV
- 解密 oracle 恢复 IV
- 魔改 AES 逆向
- T 表还原列混合系数
- pyaes 改 Sbox
- GF(2^8) 爆破 MixColumn 系数
---

## 一句话结论

服务端用固定 `K` 计算 `iv = encrypt(key, Ke)`（`encrypt` 是改了 S 盒 / T 表 / 列混合系数的**魔改 AES**），却用**标准** AES-CBC(key, iv) 解密攻击者输入并回显明文、输出 flag 密文。攻击者输入两个相同块 `b1||b1`，由回显 `o1||o2` 得 `D(b1) = o2 ⊕ b1`、`iv = o1 ⊕ D(b1) = o1 ⊕ o2 ⊕ b1`；再对魔改 AES 求逆（逆 S 盒 + 逆列混合矩阵），用 `K` 解密 `iv` 得 `key`，最后用标准 AES-CBC(key, iv) 解 flag 密文。魔改 AES 还原要点：由全零输入下 `T[0] = 0xF467D4E9`、`S[0] = 0x93`，在 GF(2^8) 上爆破出列混合系数 (8,5,7,9)，求 4×4 循环矩阵的逆得 invMixColumn 系数 (150,200,149,61)。

## 原理

- **服务端流程**（原文）：`K = b"\x01\x23\x45\x67\x89\xab\xcd\xef\xfe\xdc\xba\x98\x76\x54\x32\x10"`，`Ke = init(K)`（密钥扩展），`key = os.urandom(16)`，`iv = encrypt(key, Ke)` —— 只有这一步用魔改 AES（把 key 这 16 字节加密成 iv）；之后 `cipher = Cipher(algorithms.AES(key), modes.CBC(iv))` 是**标准 AES**：读入 hex 串解密，把结果 hex 原样打印（**不去填充、不校验 padding、无 MAC**，`cryptography` 的 `Cipher` 默认不做 PKCS7 去填充，块对齐即可，异常被 `try/except` 吞掉）；随后把 flag 填充后用同一 cipher 加密输出。
- **相同块恢复 IV**：CBC 解密第一块 `o1 = D_K(b1) ⊕ iv`，第二块 `o2 = D_K(b1) ⊕ b1`（第二块的前一密文块就是 b1）。输入两块相同的 `b1||b1`（原文送 32 字节 0x31，hex `31`×64），则 `D_K(b1) = o2 ⊕ b1`，于是 `iv = o1 ⊕ D_K(b1) = o1 ⊕ o2 ⊕ b1`，无需知道 key。
- **求 key**：`iv = Enc_modAES(key, K)`，所以 `key = Dec_modAES(iv, K)` —— 必须把魔改 AES 求逆。
- **魔改 AES 的识别与还原**（原文方法）：
  - 题目代码基于 ricmoo/pyaes 的 AES 实现（源码可搜到），Sbox 与 T1-T4 被改且未给逆变换。S 盒原首字节 `0x63, 0x7c, 0x77...` 被改成 `0x93, 0x43, 0x5D...`；`rcon` 末尾仍为 `...0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91`，`0xc5 * 2 = 0x91` 说明仍在 `GF(2^8) mod x^8+x^4+x^3+x+1` 上，即只是替换了 S 盒，不是换不可约多项式带来的副作用；逆 S 盒直接由新 S 盒建逆表。
  - T 表是 `ByteSub + MixColumn` 合并的查表加速（按列：`[s0j..s3j]^T = T0[a0c0] ⊕ T1[a1c1] ⊕ T2[a2c2] ⊕ T3[a3c3] ⊕ k_j`，ShiftRows 与 ByteSub 顺序不敏感）。假设进入轮函数前 state 全 0：`T1[0]⊕T2[0]⊕T3[0]⊕T4[0] = 0xaeaeaeae`，而标准列混合应为 `0x93939393` → 列混合矩阵系数也被改。
  - 全零输入时 `ByteSub(0) = S[0] = 0x93`，`T[0] = 0xF467D4E9`；按 T 表定义 `T[0]` 由 `cofe[0]*b0 / cofe[3]*b0 / cofe[2]*b0 / cofe[1]*b0` 组成，即 `0x93*cofe[0]=0xF4`、`0x93*cofe[3]=0x67`、`0x93*cofe[2]=0xD4`、`0x93*cofe[1]=0xE9`。用 sage `F.<x> = GF(2^8, modulus=[1,1,0,1,1,0,0,0,1])` 在 0..255 爆破得 `cofe[0]=8, cofe[3]=9, cofe[2]=7, cofe[1]=5`，即系数 `(cofe[0], cofe[1], cofe[2], cofe[3]) = (8, 5, 7, 9)`。
  - 还原循环矩阵 `c = [[8,5,7,9],[9,8,5,7],[7,9,8,5],[5,7,9,8]]`，sage `c.inverse()` 求 GF(2^8) 逆矩阵，转成数字 `cofes = (150, 200, 149, 61)`；把 `mixColumn` / `invMixColumn` 中按位置相乘的系数换成这些数（原文：改 `polynomialMutil` 乘的数）即得可逆的魔改 AES。
- **收尾**：`key = 魔改AES.decryptBlock(iv, K)`，再用标准 `AES.new(key, CBC, iv)` 解 flag 密文；原文实测输入 `31`×32 得到 32 字节解密块，按 `midVal = o2⊕b1`、`iv = o1⊕midVal` 得 iv，解出 key 与 flag。

## 触发条件

- 服务端用**未认证的 CBC 解密 oracle** 回显原始明文块（不 unpad/不因 padding 错误拒绝），且 key、iv 对所有连接固定（或同一会话内固定）；
- iv 由「用另一套（魔改）算法对 key 加密」得到，且该算法可从实现/源码逆向（或题目给了改过常数的源码）；
- flag 用同一 key/iv 的 CBC 加密输出，拿到 key+iv 即可离线解密。

## 利用步骤

1. 审计服务端：确认解密只回显 `decryptor.update+finalize` 的原始输出（无 padding 校验、无 MAC），且 `iv = encrypt(key, Ke)` 中 encrypt 为魔改 AES（源码来自 pyaes，Sbox/T 表被改）。
2. 输入两个相同的 16 字节块 `b1||b1`（如 0x31×32），得到 `o1||o2`；算 `D(b1) = o2 ⊕ b1`，`iv = o1 ⊕ o2 ⊕ b1`。
3. 逆向魔改 AES：读源码得到新 Sbox/T 表；用全零 state 求 `T[0]` 与 `S[0]`，在 GF(2^8) 上爆破出列混合系数 `(8,5,7,9)`；sage 对循环矩阵求逆得 invMixColumn 系数 `(150,200,149,61)`。
4. 用新系数改造标准 AES 实现（mixColumn/invMixColumn 的乘法系数），实现 `decryptBlock(iv, K)` 得 `key`。
5. 用标准 AES-CBC(key, iv) 解 flag 密文，得到 flag。
6. 原文还指出该方法可通杀：遇到只改 Sbox/MixColumn 系数的魔改 AES 题，都可以按「T[0] 反推系数 → GF(2^8) 求逆矩阵」流程恢复解密能力。

## PoC

```python
from Crypto.Cipher import AES as stdAES
from Crypto.Util.strxor import strxor

K = b"\x01\x23\x45\x67\x89\xab\xcd\xef\xfe\xdc\xba\x98\x76\x54\x32\x10"
hexstr = '11111111111111111111111111111111'.encode()   # 两次发送 b1||b1（hex 0x31×32）
dec = unhexlify('3205fe135b595e72c90d2613ada3087812f10dee01e66c4d1e47089a0ff0f18c')  # o1||o2
midVal = strxor(dec[16:32], hexstr[0:16])   # D(b1) = o2 xor b1
iv = strxor(dec[0:16], midVal)              # iv = o1 xor D(b1)
aes = AES()                                 # 按改造后系数实现的魔改 AES
key = aes.decryptBlock(iv, K)
flag = unhexlify('c2c06ee0...')             # 服务端输出的 flag 密文
print(stdAES.new(key, stdAES.MODE_CBC, iv).decrypt(flag))
```

sage 求列混合系数与逆矩阵：

```python
F.<x> = GF(2^8, modulus=[1,1,0,1,1,0,0,0,1])
f = lambda n: F.fetch_int(n)
# 0x93*f(i)==0xf4/0x67/0xd4/0xe9 爆破得 cofe=(8,9,7,5)（对应 cofe[0],cofe[3],cofe[2],cofe[1]）
c = matrix(F, [[f(8), f(5), f(7), f(9)], [f(9), f(8), f(5), f(7)],
              [f(7), f(9), f(8), f(5)], [f(5), f(7), f(9), f(8)]])
c.inverse()   # 系数转整数得 invMixColumn cofes = (150, 200, 149, 61)
```

说明：PoC 按原文片段整理（flag 密文与答案已去敏）；原文在真实服务上跑通并打印 flag，本会话未复测。

## 变体与关联

- 关联卡：[[ctf-crypto-aes-cbc-known-key-plaintext-reverse-iv]]（已知 key 与明文逆推 IV 的对偶题）、[[crypto-aes-cbc-padding-oracle-arbitrary-plaintext-encryption]]（CBC 预言机类）、[[ctf-crypto-tweakable-aes-round-constant-cancel-key-recovery]] / [[ctf-reverse-aes-mixcolumns-extra-xor-0x55]] / [[ctf-reverse-aes256-custom-rcon-key-schedule-decrypt]]（其它魔改 AES 还原思路）。
- 变形：若 iv 生成用的是标准 AES（或已知系数），直接标准解密即可；若 oracle 有 pad 校验，可先发包满足 padding 或改走 padding oracle 思路；若解密与加密都换成魔改 AES，则 flag 也要用魔改逆函数解。
- 关联知识点：T 表 = ByteSub+MixColumn 合并查表（见原图 02 的 T-table 结构式）；标准列混合矩阵为循环阵 `[[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]`（原图 03）。

## 检测与防御

- 解密 oracle 不做认证（无 MAC/无 padding 校验）会泄露 XOR 关系：给 CBC 解密接口加 HMAC 校验、拒绝非法 padding、不直接回显明文（更不应回显原始块）。
- 不要把 IV 设为「密钥经另一算法加密」的结果并暴露对应解密能力：IV 应随机且独立；不要自创/魔改密码学算法（Sbox、T 表、列混合系数都可从已知明文/全零输入反推）。
- 完整性：用 AEAD（AES-GCM）替代；flag 输出前确认攻击者无「解密预言机 + 加密形态」的组合条件。
