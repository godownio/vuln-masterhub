---
id: ctf-reverse-mips-bit-reversal-code-decrypt-xor-flag
title: MIPS 逆向：函数体每字节按位反转（bit-reversal）后才是真实指令，flag 数据依次异或 i+1、区间异或 0x30、再按周期 4 异或字节表
type: scenario
domain: ctf
path: ctf/reverse
technique: mips-bit-reversal-code-decrypt-xor-flag
tags:
- reverse
- mips
- bit-reversal
- xor
- code-encryption
- ctf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1456
  verified_at: '2026-12-21T05:19:30+08:00'
  notes: 已对照原文 MIPS 逆向题节核对：输入长度 38、byte_412038 三层异或（i+1、区间[5,37)异或 0x30、周期 4 表 [0x73,0x63,0x74,0x66]）、sub_400B3C(0x1D8) 逐字节按位反转解密脚本均与原文一致；flag 原值未入卡。
url: /docs/ctf/reverse/ctf-reverse-mips-bit-reversal-code-decrypt-xor-flag/
draft: false
kb_aliases:
- MIPS 位反转解密
- bit-reversal 代码段还原
- MIPS 逆向 flag 异或
- 逐字节按位反转
- 异或 (i+1) 与 0x30
---

## 一句话结论

MIPS 题里 `sub_400B3C`（长度 0x1D8）在静态数据中是**逐字节按位反转**（8 个 bit 顺序整个倒过来）存放的密文，逐字节 bit-reverse 后才得到可反汇编的代码；flag 数据 `byte_412038` 共 38 字节，按三段可逆变换还原：先全部异或 `i+1`，再把索引 5..36 异或 0x30，最后对 5..36 周期 4 异或字节表 `[0x73,0x63,0x74,0x66][(i-5)%4]`。

## 原理

- **bit-reversal 代码加密**：把原始字节 v 的第 j 位（j=0..7）搬到第 7-j 位：`vv |= ((v>>j)&1) << (7-j)`。原文的 `sub_400B3C` 以这种形式存放，直接反汇编会得到无效/乱码指令；逐字节还原后写回新文件再反汇编，才能看到校验逻辑。
- **flag 数据的三层异或**（`byte_412038` 起始的 38 字节）：
  1. 全部 38 字节：`a[i] ^= i + 1`（i 从 0 起）；
  2. 区间 `[5, 37)`：`a[i] ^= 0x30`；
  3. 区间 `[5, 37)`：`a[i] ^= [0x73, 0x63, 0x74, 0x66][(i - 5) % 4]`。
- **异或自反**：三层都是异或，按同样顺序（或逆序）再做一次就是解密；解密后即得形如 `xxx{...}` 的可读 flag。
- **输入长度**：原文校验要求输入长度 38，与 flag 字节数一致。

## 触发条件

- MIPS 架构 ELF（原文在 MIPS 上），校验函数与被加密的子函数（sub_400B3C）需要先解密代码段才能静态分析；
- 比较用的目标字节数组是静态可见的（如 `byte_412038`），或其变换在解密后的代码里可读。

## 利用步骤

1. 用 IDA/Ghidra 载入 MIPS ELF，发现 `sub_400B3C` 起始地址与长度 0x1D8，反汇编内容异常。
2. dump 该段字节，写脚本逐字节 bit-reverse（`vv |= ((v>>j)&1) << (7-j)`），把结果写回文件后在原地址重新反汇编。
3. 从还原后的代码读出校验流程：输入长度 38，以及 `byte_412038` 的三层异或变换。
4. 对 `byte_412038` 的 38 字节按 1→2→3 的顺序做同样异或（异或自反），输出字符串即 flag。

## PoC

```python
# 1) 还原按位反转加密的代码段（原函数体 0x1D8 字节）
data = open("sub_400B3C.bin", "rb").read()
out = bytearray()
for v in data:
    vv = 0
    for j in range(8):
        vv |= ((v >> j) & 1) << (7 - j)
    out.append(vv)
open("code.bin", "wb").write(out)

# 2) 还原 flag
a = [0x72, 0x61, 0x77, 0x62, 0x7E, 0x07, 0x35, 0x2E, 0x26, 0x24, 0x31, 0x38, 0x28, 0x12, 0x35, 0x07,
     0x18, 0x22, 0x2F, 0x0F, 0x26, 0x34, 0x71, 0x25, 0x10, 0x20, 0x27, 0x37, 0x24, 0x32, 0x23, 0x0B,
     0x18, 0x0E, 0x1F, 0x0F, 0x52, 0x5B]
for i in range(38):
    a[i] ^= i + 1
for i in range(5, 37):
    a[i] ^= 0x30
for i in range(5, 37):
    a[i] ^= [0x73, 0x63, 0x74, 0x66][(i - 5) % 4]
print(bytes(a).decode())
```

## 变体与关联

- 关联：[[ctf-reverse-elf-rwx-selfdecrypt-staged-transform]]、[[ctf-reverse-per-char-transform-lookup-table-brute]]、[[ctf-reverse-byte-multiply-reverse-26-byte-check-inverse]]（同为"逐字节可逆变换"类逆向）；
- 关联：[[ctf-reverse-byte-order-reversed-file-rot47-variant]]（同为位序/字节序层面的混淆还原）。
- 变体：按位反转也可用查表/位操作指令（如位反转表）；周期 4 异或表本质上就是短密钥循环异或。
- 边界：bit-reversal 还原后需按原地址/原字节序重新落盘再反汇编（MIPS 有大小端之分，注意 ELF 字节序）。

## 检测与防御

- 逆向类手法；代码防护角度可用代码段加密/自解密、控制流平坦化等提高静态分析成本（但动态 dump 仍可还原）。
- 对关键校验逻辑可用多种可逆变换叠加、把密钥分散到多处计算，避免单一 XOR 常量表被一眼还原。
