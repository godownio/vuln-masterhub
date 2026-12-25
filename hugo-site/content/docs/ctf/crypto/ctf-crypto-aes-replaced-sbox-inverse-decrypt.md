---
id: ctf-crypto-aes-replaced-sbox-inverse-decrypt
title: AES 实现仅 S 盒被替换：用题目给的 s_box 建逆表 inv_s_box[s_box[i]]=i，密钥扩展同用该表，按标准逆轮序解密
type: scenario
domain: ctf
path: ctf/crypto
technique: aes-replaced-sbox-inverse-decrypt
tags:
- ctf
- crypto
- aes
- custom-sbox
- inverse
- decrypt
cve: []
severity: low
confidence: high
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/ctf/crypto/ctf-crypto-aes-replaced-sbox-inverse-decrypt/
draft: false
kb_aliases:
- AES 魔改 S 盒
- S 盒被替换的 AES
- 自定义 s_box AES 解密
- inv_s_box 逆表
- AES 改 S-box
---

## 一句话结论

题目给一份"看起来标准"的 AES 实现、key 和密文，但对照标准流程会发现 256 项的 `s_box` 被整体替换（ShiftRows / MixColumns / r_con / 轮结构都不变）：不要用标准 AES 直接解密（结果不对）；用题目给的 `s_box` 建逆表 `inv_s_box[s_box[i]] = i`，让 InvSubBytes 用逆表、密钥扩展的 SubWord 仍用给定 `s_box` 重算轮密钥，再按标准逆轮序解密即可还原明文。

## 原理

- AES 解密是加密的逆：InvSubBytes 需要 S 盒的逆置换；S 盒被换后，逆表必须由同一张 `s_box` 重建，而不是标准 AES 的逆 S 盒。
- 密钥扩展（KeyExpansion）每轮对 word 做 SubWord，用的也是这张 `s_box`；所以轮密钥必须用给定 `s_box` 重新展开，不能拿标准 AES 库或标准 S 盒算出的轮密钥。
- 除 S 盒外全部标准：`r_con = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)`、ShiftRows 行移位量 1/2/3、xtime 的 0x1B 约简、MixColumns 的 2/3 系数、InvMixColumns 的标准实现都不变，所以只需替换正/逆两张表，无需重写轮函数。
- 为什么容易踩坑：直接用标准 AES 库（或标准 S 盒脚本）解密不会报错，只会得到乱码；"结果不正确"不代表思路错，而是 S 盒没对上。先 diff `s_box` 与标准 S 盒（首项 0x63, 0x7C, 0x77, 0x7B…）即可确认。

## 触发条件

- 题目给出 AES 加/解密源码、key、密文（或 IV），源码里带 256 项 `s_box` 数组（或 T 表）。
- 用标准 AES 解密得不到可读明文；把 `s_box` 与标准 S 盒逐项对比可发现被替换。
- 其余轮函数为标准 AES（4×4 state、10 轮）。

## 利用步骤

1. 通读实现，确认是 AES（4×4 state、10 轮、r_con 如上），确认 `s_box` 是否被换。
2. 用题目 `s_box` 建逆表：`inv_s_box = [0]*256; for i in range(256): inv_s_box[s_box[i]] = i`。
3. 用题目 `s_box` 展开轮密钥：`_expand_key(bytes2matrix(key))` 中 `word = [s_box[b] for b in word]`（SubWord 用同一张表），得到 skeys[0..10]。
4. 解密（与加密对称的逆序）：密文 → `AddRoundKey(skeys[10])` → `InvShiftRows` → `InvSubBytes(inv_s_box)`；然后 i = 9..1 循环：`AddRoundKey(skeys[i])` → `InvMixColumns` → `InvShiftRows` → `InvSubBytes`；最后 `AddRoundKey(skeys[0])`。
5. 把 4×4 state 按行拼回字节得明文；若为 flag 格式即验证成功。

## PoC

```python
s_box = [...]  # 题目源码里被替换的 256 项 S 盒（不是标准 AES S 盒）
inv_s_box = [0] * 256
for i in range(256):
    inv_s_box[s_box[i]] = i

def inv_sub_bytes(s):
    for i in range(4):
        for j in range(4):
            s[i][j] = inv_s_box[s[i][j]]

# 轮密钥用题目 s_box 重算：_expand_key 的 SubWord 为 word = [s_box[b] for b in word]
skeys = expand_key(bytes2matrix(key))   # 其余 r_con 同标准

state = bytes2matrix(enc)
add_round_key(state, skeys[-1]); inv_shift_rows(state); inv_sub_bytes(state)
for i in range(9, 0, -1):
    add_round_key(state, skeys[i]); inv_mix_columns(state); inv_shift_rows(state); inv_sub_bytes(state)
add_round_key(state, skeys[0])
print(bytes(state[0] + state[1] + state[2] + state[3]))
```

## 变体与关联

- 变体：只换 `s_box` 的一部分；同时换 r_con / MixColumns 系数（需重建逆矩阵）；T 表实现要先还原 T 表再求逆；S 盒有重复/缺失字节时另有侧信道玩法。
- 关联：[[ctf-crypto-aes-cbc-decrypt-oracle-duplicate-block-iv-recover-custom-aes-inverse]]（同属"魔改 AES 求逆"，但叠加了 CBC 解密 oracle 与相同块恢复 IV）、[[ctf-crypto-aes-sbox-duplicate-missing-byte-random-block-z3-base64]]（S 盒重复/缺失字节）、[[ctf-crypto-tweakable-aes-round-constant-cancel-key-recovery]]（改轮常数）、[[ctf-crypto-aes-int-state-sbox-oob-key-leak]]。
- 边界：若实现用预计算轮密钥（密钥扩展不依赖 s_box），则只需 `inv_s_box`；若连 InvMixColumns 也被改，要按其矩阵求逆而不是套标准逆列混合。

## 检测与防御

- 出题角度：替换 S 盒是最简单的"魔改 AES"，考察是否读源码而不是直接套库。
- 现实防御：生产环境不要自实现 AES 或魔改 S 盒（破坏密码学性质、可能引入弱点），使用标准库的 AEAD（AES-GCM / ChaCha20-Poly1305）。
- 审计：代码里出现非标准 `s_box` 表、标准常量 0x63 被替换，应视为高危的自定义密码实现。
