---
id: ctf-crypto-des-round-keys-known-round-state-substitution-bruteforce
title: DES 已知全部 16 个轮密钥与某一轮中间态：改开源 DES，枚举替换第 i 轮后的 (L,R) 继续跑完剩余轮，输出可读串（79307572394F6F64 → y0ur9Ood）
type: scenario
domain: ctf
path: ctf/crypto
technique: des-known-round-keys-intermediate-state-round-substitution
tags:
- ctf
- crypto
- des
- round-key
- intermediate-state
- feistel
- brute-force
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1330
  verified_at: '2026-12-16T20:02:41+08:00'
  notes: 已对照原文 DES 分组密码题代码核对：16 个 48 位轮密钥硬编码替换 subkeylist、if(i==ii) 注入 64 位中间态（'10010010110110010001010100100101' / '00000001000110011110000100101011'）、DES(text,key,flag,ii) 结构与 for i in range(16) 枚举、输出 79307572394F6F64 转 ASCII 得 y0ur9Ood，均一致。无 sources/source_url，domain 与 path 首段一致，未含赛事/题目名；无版本声明。
url: /docs/ctf/crypto/ctf-crypto-des-round-keys-known-round-state-substitution-bruteforce/
draft: false
kb_aliases:
- DES 已知轮密钥
- 已知某一轮加密结果
- DES 中间态替换轮
- 轮密钥硬编码 DES
- DES 逐轮注入中间值
- DES round key 泄露
---

## 一句话结论

题目给出 DES 的全部 16 个 48 位轮密钥（round keys）和“某一轮加密后的中间结果”时，不必求主密钥：拿开源 DES 实现把子密钥表替换成给定轮密钥，循环 `ii=0..15`，在每轮结束后把 `(Ln,Rn)` 强制写成给定的 64 位中间态、继续跑剩余轮次，最后做末置换/IP 逆置换并转字符；输出 `79307572394F6F64` 对应的 ASCII 是 `y0ur9Ood`（正确的那一轮即答案）。

## 原理

- **DES 是 16 轮 Feistel**：明文先 IP 置换得 `L0,R0`（各 32 位）；每轮 `Rn_expand=E(Rn)` 扩成 48 位，与 48 位子密钥 `subkey[i]` 异或后进 8 个 S 盒、P 置换，再与 `Ln` 异或成新的 `Rn`，并交换 `(Ln,Rn)`；16 轮后交换左右、做 `IP^-1` 得 64 位密文。整个轮函数在给定轮密钥时是确定且可正向计算的。
- **已知轮密钥 + 中间态意味着什么**：给定一轮结束后的 `(L_i,R_i)`（64 位），以及从第 i 轮以后的所有轮密钥，就可以从该中间态继续跑 `i+1..15` 轮，得到最终输出；不需要知道 master key，也不需要 key schedule（原文直接硬编码了 16 个 48 位 `subkeylist`）。
- **枚举中间态所属轮次**：题目只给了“某一轮的结果”而未说哪一轮，因此把“在第 `ii` 轮后用给定 64 位替换 `(Ln,Rn)`，再跑剩余轮”的逻辑包成循环，`ii` 从 0 到 15 各跑一次，打印 `IP^-1` 结果的十六进制/ASCII。只有正确的轮次会让后续轮次落在题目预期的位置（或输出可读 flag 片段）；原文跑出某次输出 `79307572394F6F64`，按字节转 ASCII 即 `y0ur9Ood`。
- **实现要点**：开源 DES 代码里的 `subkeylist = createSubkey(key)` 一行要被替换为给定的 16 个轮密钥（原始实现里 `flag="-1"` 时把子密钥列表反转用于解密）；在轮循环 `(Ln,Rn)=P(...)` 之后加 `if i == ii: Ln,Rn = 给定中间态的高32/低32`。注意位序/大小端：开源代码用字符串位串（'0'/'1'）表示，64 位中间态按前 32 位作 `Ln`、后 32 位作 `Rn`（原文 `Mingwen = "100100101101...00101011"` 拆成两个 32 位常量）。
- **为什么可行**：轮函数可逆且各轮密钥已给出，唯一未知的是中间态对应轮号（至多 16 种）；穷举轮号成本可忽略。若中间态缺失部分位，还可在此基础上逐位/逐块爆破补齐。

## 触发条件

- DES/类似 16 轮 Feistel 题给出全部轮密钥（每轮 48 位）与某一轮的 64 位中间结果，或给出足够从中间继续的轮密钥片段。
- 标准 DES 的 IP/E/S/P/IP^-1 表与轮结构已知（可用现成开源实现，如 Python 版 DES）；题目未改 S-box/置换。
- 可修改开源实现（替换 key schedule 输出、在指定轮后注入中间态）并枚举轮号。
- 若给的是加密方向中间态→密文，则正向继续；若给的是解密方向，则按需反转轮密钥或改跑逆向轮。

## 利用步骤

1. 整理题目给的 16 个轮密钥（明文/hex/二进制位串）与 64 位中间结果，确认位序（MSB first）与每个轮密钥的 48 位长度。
2. 找一份开源 DES（带 S_MATRIX/P_MATRIX/IP_MATRIX/IP_INVERSE_MATRIX/E_MATRIX/COMPRESS_MATRIXS 与 `createSubkey`）。
3. 把 `subkeylist` 替换成题目给的 16 个轮密钥（不再由 master key 生成）；在轮循环里 `P()` 之后加入：`if i == ii: Ln, Rn = known_L, known_R`（中间态前/后 32 位）。
4. 对 `ii` 从 0 到 15 逐一运行 `DES(intermediate, key, ii=ii)`，打印输出 hex；把输出按字节转 ASCII/检查 flag 格式，找到可读的 `y0ur9Ood`（或题目要求的片段）。
5. 若没有可读输出：检查轮号是否 1-based/是否在交换前后注入、是否把 L/R 顺序弄反（DES 最后一轮不交换）、位串是否反序（把 64 位整体倒序试）；必要时同时尝试将子密钥顺序反转（解密方向）。
6. 把正确 `ii` 对应输出转字符串作为答案；若还需还原完整明文，可在正确注入点之前用逆向轮函数反推前几轮。

## PoC

原文实现的核心结构（以位串表示的 DES 变量，`subkeylist` 由题目轮密钥覆盖）：

```python
# ... 开源 DES 的表：S_MATRIX / P_MATRIX / IP_MATRIX / E_MATRIX / IP_INVERSE_MATRIX ...

def DES(text, key=None, flag="0", ii=-1):
    InitKeyCode = IP(text)                 # 64 位中间态经 IP
    subkeylist = [ ...16 个题目给的 48 位轮密钥... ]   # 原文替换掉 createSubkey(key)
    Ln, Rn = InitKeyCode[0:32], InitKeyCode[32:]
    if flag == "-1":
        subkeylist = subkeylist[::-1]
    for i, subkey in enumerate(subkeylist):
        Rn_expand = E_expend(Rn)
        S_Input = int(Rn_expand, 2) ^ int(subkey, 2)
        S_sub_str = S_sub(S_Input)
        Ln, Rn = P(Ln, S_sub_str, Rn)
        if i == ii:
            # 给定中间态的前/后 32 位
            Ln, Rn = "10010010110110010001010100100101", "00000001000110011110000100101011"
    Ln, Rn = Rn, Ln
    return IP_inverse(Ln, Rn)

known = "1001001011011001000101010010010100000001000110011110000100101011"  # 64 位中间态
for i in range(16):
    out = DES(known, ii=i)
    print(i, hex(int(out, 2)))
# 其中一组输出 0x79307572394F6F64 → bytes.fromhex("79307572394F6F64") = b"y0ur9Ood"
```

说明：原文代码的明文/中间态 64 位由两个 32 位常量拼成；输出 `79307572394F6F64` 是字节序转 ASCII 得到 `y0ur9Ood`，若你的位串约定相反需按字节反序核对。

## 变体与关联

- 中间态位置的轮号未知 → 列举 0..15 即本卡；若中间态是加密/解密两个方向，分别试两种子密钥顺序（`flag="-1"` 反转子密钥）与 L/R 交换位置。
- 只给部分轮密钥/部分中间位 → 对未知位爆破补全（按位或字节），利用可打印性/哈希校验筛候选。
- 已知某轮差分/故障输出（DFA）→ 不是本卡；可参考 [[ctf-crypto-4round-des-custom-sbox-linear-cryptanalysis]]、[[ctf-reverse-modified-des-sbox-table-replace-decrypt]] 等 S 盒变体卡。
- 实现变体：用 PyCryptodome 的 DES 需要先构造轮密钥再覆盖内部 round keys 或自己实现 16 轮；也可用 bitstring/int 移位版本实现同一注入逻辑。
- 关联：[[ctf-crypto-4round-des-custom-sbox-linear-cryptanalysis]]、[[ctf-reverse-des-red-herring-pkcs7-padded-plaintext]]、[[code-analysis-reverse-des-3des-identification-decrypt]]。

## 检测与防御

- 这是 CTF 题型的“已知中间值/轮密钥”恢复；现实中泄露轮密钥或中间态等价于密钥材料泄露，应视为严重事件。
- 防御：DES 已不安全（56 位密钥），应使用 AES 等现代分组密码与安全密钥管理；不要把轮密钥、中间状态、故障输出暴露给攻击者；对故障注入/侧信道做屏蔽。
- 测试/出题侧：如果只想考察 DES 结构，不要额外泄露全部轮密钥就能解密；若泄露轮密钥，方案即被本卡快速枚举。
