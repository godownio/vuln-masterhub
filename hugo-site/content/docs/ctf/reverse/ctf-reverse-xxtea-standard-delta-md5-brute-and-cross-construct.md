---
id: ctf-reverse-xxtea-standard-delta-md5-brute-and-cross-construct
title: 两道 XXTEA 题：由常数 0x9E3779B9 识别 XXTEA 家族；未知末 2 字节按 md5 提示爆破密文（输出还 xor 0x17）；account/password 交叉构造使 s2^0xcc 解密常量成立
type: scenario
domain: ctf
path: ctf/reverse
technique: xxtea-standard-delta-md5-brute-cross-construct
tags:
- ctf
- reverse
- xxtea
- tea
- brute-force
- md5
- crypto-identify
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1321
  verified_at: '2026-12-16T13:38:06+08:00'
  notes: 已对照原文与截图核对：0x9E3779B9 识别 XXTEA、密文末 2 字节按 md5 提示爆破、输出 xor 0x17（截图）、account/password 构造 s2^0xcc 均与原文一致；未复测。
url: /docs/ctf/reverse/ctf-reverse-xxtea-standard-delta-md5-brute-and-cross-construct/
draft: false
kb_aliases:
- XXTEA 题解
- xxtea 爆破末尾字节 + md5
- XXTEA 常数 9E3779B9 识别
- account password xxtea 构造
---

## 一句话结论

两道逆向题都用 XXTEA，识别入口是算法里的常数 `0x9E3779B9`（TEA 家族 delta）。题一：16 位 flag 十六进制后按 4 个 dword 做 XXTEA **解密**，并要求解出字符串最后一字节 < 4（padding 判定）；后面还有一个不改变输入的 check，但密文末尾 2 字节未知、题目又给了 md5 提示 → 直接爆破那 2 字节（`0xff × 4` 组合），对候选 `flag{hex}` 求 md5 命中即得。题二：account 作 XXTEA 密钥加密一串常量得 s1，password 变换后索引 data 构造 s2，`s2[i]^0xcc` 后解密 s1 要求末字节 < 4 —— 因常量密文末字节本 < 4，直接令 account == s2^0xcc 即可交互拿 flag。

## 原理

- **XXTEA 识别**：`sub_555555555180` 把输入的 16 字节十六进制按 4 个 dword 处理，循环里用常数 `0x9E3779B9`（标准 TEA/XTEA/XXTEA 的 delta），配 `xxtea.decrypt(..., padding=False)` 即可还原；解密后字符串最后一字节要 `< 4` 是题目自己的校验。
- **题一（爆破未知 2 字节 + md5）**：
  - flag 长 16、先 hex 编码；程序对输入做 XXTEA 解密与一个 check（“最后一轮 check 并不会改变输入的值”），要输出 `Bingo!`。
  - 已知密文数组 `[0x55,0x7e,0x79,0x70,0x78,0x36,0,0]`，只有最后两位未知；hint 给了 md5 → 对末两字节（`cipher[6]=i(0..0xff)`, `cipher[7]=j(0..3)`）暴力组合，逐次 `xxtea.encrypt(密文, key)` 取 hex 拼成 `flag{...}` 求 md5 比对 hint。
  - key 为 16 字节数组 `c7 e0 c7 e0 d7 d3 f1 c6 d3 c6 d3 c6 ce d2 d0 c4`。
  - 命中输出 `flag{05e8a376e4e0446e}`。
- **题二（account / password 交叉构造）**：
  - 程序用 `account` 作 XXTEA 密钥加密一串常量得 s1；用 `password` 做变换后索引 data 构造字符串 s2；把 s2 每位 `^0xcc` 后用作密钥解密 s1，解密结果最后一位 `< 4` 就 get flag。
  - 观察：第一次加密的常量最后一位 `< 4`。于是无需逆 XXTEA——只要让解密 s1 的结果回到那个常量即可；令 account == s2^0xcc 成立（例如发 account="2"*16，password="1"*16，data 里把某位设成 `ord('2')^0xcc` 使 s2 对应位为 0xCC^'2'），交互即得 flag（原文 `flag{f8b1644ac14529df029ac52b7b762493}`）。

## 触发条件

- CTF 逆向题给出二进制/交互程序，内部使用 TEA 家族算法（常量 0x9E3779B9、移位 4/5、轮数 32 等）加固定密钥。
- 题一会给出 md5 提示或可爆破的小空间；题二的拼装/密钥派生可由输入可控构造。

## 利用步骤

1. 反编译找加密函数：见 `0x9E3779B9` → 试 `xxtea.decrypt/encrypt(padding=False)` 验证（题一直接能解）。
2. 题一：从程序/题面拿密文（末 2 字节未知）与 xxtea key 数组；枚举 `i in 0..0xff, j in 0..3` 设 `cipher[6]=i, cipher[7]=j`，`xxtea.encrypt(cipher, key).hex()` 拼 `flag{...}` 求 md5 与 hint 比对 → 打印命中 flag。
3. 题二：明确 XXTEA 密钥=账户字段、s2 来自 password 变换索引 data；令 data 中某字节 `ord(x)^0xcc` 使 s2 某位固定，发 `account = s2^0xcc` 等参数，从交互返回直接读 flag。
4. 押上 md5/hint/返回文案校验。

## PoC

```python
# 题一：爆破密文末 2 字节 + md5 比对
import xxtea, hashlib
key = ''.join(chr(i) for i in [0xc7,0xe0,0xc7,0xe0,0xd7,0xd3,0xf1,0xc6,0xd3,0xc6,0xd3,0xc6,0xce,0xd2,0xd0,0xc4])
cipher = [0x55,0x7e,0x79,0x70,0x78,0x36,0,0]
for i in range(0xff):
    for j in range(4):
        cipher[6], cipher[7] = i, j
        t = xxtea.encrypt(''.join(chr(k) for k in cipher), key).encode('hex')
        t = "flag{" + t + "}"
        if hashlib.md5(t).hexdigest() == "5f8243a662cf71bf31d2b2602638dc1d":
            print(t)   # flag{05e8a376e4e0446e}

# 题二：交互直接构造
from pwn import *
p = remote(HOST, 20000)
sa("account:", "2"*16)
sa("password:", "1"*16)
sa("data:", ("1"*36 + chr(ord('2')^0xcc) + "23456").encode('hex'))
p.interactive()
```

说明：PoC 按原文脚本整理（远程地址已去）；原文两题均跑通拿到 flag，本会话未复测。

## 变体与关联

- 关联：[[ctf-reverse-modified-xxtea-mx-rounds-4-plus-60-over-n]]、[[ctf-reverse-xxtea-custom-delta-derived-key]]（魔改/自定义 delta 的 XXTEA —— 本题为**标准 XXTEA** + 小空间爆破/构造）、[[ctf-reverse-tweakable-aes-round-constant-cancel-key-recovery]]。
- 变体：TEA 家族还有 XTEA（不同 round function）、XTEA/XXTEA 的 delta 被改时需看常数与移位；未知字节数更大时可结合 md5/长度扩展或已知明文前缀缩短爆破。

## 检测与防御

- 出题/防护：不要把 md5 提示与未知密文字节同时给出（可直接离线爆破）；密钥/答案空间要足够大；也可避免让解密结果可被常量原样构造。
- 分析：见 0x9E3779B9 / 0x61C88647 等常数直接联想 TEA 家族；合法 padding 校验（末字节 <4）常是自设陷阱。
