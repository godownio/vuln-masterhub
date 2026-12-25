---
id: ctf-reverse-msp430-rc4-keygen-single-byte-brute
title: MSP430 单片机固件逆向：IDA 选 MSP430 反汇编识别 RC4，keygen 把单字节 i 线性派生进 key[4..7]（3i、2i、(i&0x74)<<1、i+0x50），枚举 0..255 试 ARC4 得明文
type: scenario
domain: ctf
path: ctf/reverse
technique: msp430-firmware-rc4-keygen-single-byte-derived-brute
tags:
- ctf
- reverse
- msp430
- firmware
- rc4
- brute-force
- ida
- keygen
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1396
  verified_at: '2026-12-19T22:48:48+08:00'
  notes: 已对照原文与脚本核对 MSP430 RC4 keygen 单字节派生与 256 次枚举；key[6] 口径差异已在卡内注明；原文未给受影响版本
url: /docs/ctf/reverse/ctf-reverse-msp430-rc4-keygen-single-byte-brute/
draft: false
kb_aliases:
- MSP430 固件逆向
- IDA MSP430 反汇编
- RC4 密钥单字节爆破
- keygen 单字节派生 key
- ARC4 枚举 256
- 单片机固件 RC4 爆破
---

## 一句话结论

一份 MSP430G2553 单片机的 hex/elf 固件里保留了 `RC4_code`、`keygen`、`main` 等函数名：keygen 把地址 0x28 处的未知单字节 `i` 按 `key[4]=3i`、`key[5]=i<<1`、`key[6]=(i&0x74)<<1`、`key[7]=i+0x50` 写进 8 字节 key 的后四位（前四位是固定前缀，数据段里有一串形如字母表+固定前缀+`0000` 的 20 字符常量），RC4 解密后的密文是一段固定 hex。未知量只有一个字节，直接枚举 `i∈[0,255]` 生成 256 个 key 用 ARC4 解密，挑出含 `CTF` 字样（或可读文本）的就是明文。

## 原理

- **固件识别**：拿到 hex → elf/out 后用 IDA 选 MSP430 处理器反汇编（IDA 对 MSP430 优化不足，部分指令需对照指令集人工看）；`RC4_code`、`keygen`、`main` 函数名保留，一眼看出 RC4。
- **keygen（0x4017xx 一带）**：`mov.b &28h, R15` 取未知字节 `i`，随后 `mov.b R15,R13 / mov.w R13,R14 / rla.w R14 / add.w R14,R13` 得 `3i` → `mov.b R13,4(R12)` 存 `key[4]`；`rla.b R14` 得 `i<<1` 存 `key[5]`；`and.b #74h,R14 / rla.b R14` 得 `(i&0x74)<<1` 存 `key[6]`；`add.b #50h,R15` 得 `i+0x50` 存 `key[7]`。（原文正文把 key[6] 写作 `i&0x74`，爆破脚本按 `((i&0x74)*2)&0xFF`，以汇编与脚本为准。）
- **key 的其它位**：`RC4_code` 的参数里有 8，推测 key 长 8；只找到 4 个字节的固定前缀与一串末尾 4 个 `0` 的字母表常量，所以 key = 固定 4 字节前缀 + key[4..7]，只剩 1 字节未知。
- **爆破**：`for i in range(0x100)` 按上式生成 `key = 前缀 + chr(k4..k7)`，`ARC4.new(key).decrypt(cipher)`，判断明文是否含 `CTF`（或可打印）即可命中。

## 触发条件

- MSP430 等单片机的固件逆向题，可执行文件含 RC4 特征且密钥一部分由单一未知字节派生；
- 密文 hex 已知（在固件常量或内存 dump 中）；
- 未知字节空间小（1 字节 256 种）且明文有可判定特征（flag 格式）。

## 利用步骤

1. 用 IDA 的 MSP430 处理器反汇编 hex→elf 的 out 文件，找 `main`：调 `keygen(key 地址)`，再调 `RC4_code`（key 长度 8）并校验明文。
2. 看 `keygen` 的后半段：从 `&28h` 取 `i`，按 `3i`、`2i`、`(i&0x74)<<1`、`i+0x50` 写 key[4..7]；前 4 字节由数据段里带 4 个 `0` 的字母表串推得固定前缀。
3. 取密文 hex，用 ARC4 枚举 0..255 解密，按 `CTF` 子串或可打印性筛出明文。

## PoC

```python
from Crypto.Cipher import ARC4

cipher = bytes.fromhex("2db7b1a0bda4772d11f04412e96e037c370be773cd982cb03bc1eade")
PREFIX = b"<4字节固定前缀>"          # 由数据段字母表串中 0000 前的固定串得到
for i in range(0x100):
    k4 = (i * 3) & 0xFF
    k5 = (i * 2) & 0xFF
    k6 = ((i & 0x74) * 2) & 0xFF
    k7 = (i + 0x50) & 0xFF
    plain = ARC4.new(PREFIX + bytes([k4, k5, k6, k7])).decrypt(cipher)
    if b"CTF" in plain:
        print(i, plain)
```

## 变体与关联

- 关联：[[ctf-reverse-modified-rc4-bitmix-per-char-bruteforce]]（RC4 变形 + 小空间爆破的另一题）、[[ctf-reverse-base58-xor-key-bruteforce]]。
- 变体：未知量若为 2 字节则 65536 次仍可跑；明文字段换成 `flag{`/`CTF{`/可打印比例；key 派生换成查表或位运算也同理。
- 边界：IDA 对 MSP430 分析不全会漏指令，需要对照 MSP430 指令集确认 `rla`/`bis`/`and` 语义。

## 检测与防御

- **出题/防护**：密钥派生不要只依赖 1 字节未知量（或把未知字节并入更长的密钥空间），校验前先派生失败退出，避免离线 256 次枚举；固件里别留 `RC4_code`/`keygen` 这类明显函数名。
- **分析侧**：先找已知明文校验点（`CTF` 子串）作筛；IDA 处理器选 MSP430G2553 并对关键函数手动对照指令集。
