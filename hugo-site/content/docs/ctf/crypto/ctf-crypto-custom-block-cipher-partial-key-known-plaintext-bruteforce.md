---
id: ctf-crypto-custom-block-cipher-partial-key-known-plaintext-bruteforce
title: 自定义分组密码 key 高位已知：已知明文头爆破剩余 20bit 恢复密钥
type: scenario
domain: ctf
path: ctf/crypto
technique: custom-block-cipher-partial-key-known-plaintext-bruteforce
tags:
- ctf
- crypto
- custom-cipher
- bruteforce
- partial-key
- known-plaintext
- sbox
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1125
  verified_at: '2026-12-13T06:50:54+08:00'
  notes: 已对照原文核对；独立复算 key=0xECB4F678 时 encrypt 首块与密文首块一致并解出可读明文；已编辑去除比赛前缀字样
url: /docs/ctf/crypto/ctf-crypto-custom-block-cipher-partial-key-known-plaintext-bruteforce/
draft: false
kb_aliases:
- 部分密钥爆破
- 已知明文头
- 自定义密码密钥爆破
- 20bit 密钥空间
- 替换盒分组密码
---

## 一句话结论

题目给出自定义分组密码的实现，且 key 注释只泄露了高位（`0xECB...`，4 字节 key 中 12bit 已知、20bit 未知）；由于 flag 有固定前缀，密文第一个分组的明文已知（如 `flag`），枚举剩余 5 个十六进制半字节（`16^5 ≈ 100 万`），用题目自带的加密函数只加密这个已知分组并与密文首块比对，即可唯一确定 key，再解密全文。

## 原理

- **密钥空间不足**：4 字节 key 的 8 个十六进制字符中 3 个已知，未知部分仅 5 个 nibble，即 `16^5 = 1,048,576` 种，远低于 2^32。
- **确定性映射**：分组密码对同一 key、同一明文块输出固定密文块；用已知明文块 `P0` 和密文首块 `C0` 构造校验条件 `encrypt(P0, key) == C0`。
- **误判概率**：每次候选命中概率约 `2^-32`（4 字节块），在 `2^20` 次枚举中期望误报约 `2^-12`，实际几乎唯一；仍可用第二块明文/flag 格式二次确认。
- **为什么能快速枚举**：每个候选只需对 4 字节块做 10 轮替换 + 轮密钥异或，纯 Python 亦可在分钟级完成；若未知位更多可换 C 实现/GPU 或利用更多已知明文。

## 触发条件

- 提供加密/解密源码，key 的构造或注释泄露了部分比特/字节（如 `0xECB...`）。
- 未知密钥空间可枚举（约 `<= 2^32`）。
- 明文有已知前缀/固定格式，使首个分组内容已知；或能获得任意已知明文-密文对。
- 加密分组较小（本例 4 字节），验证成本低。

## 利用步骤

1. 读源码确定 key 的表示与解析方式（如 8 个十六进制字符 `int(key, 16)`），确认已知前缀与未知位数。
2. 从密文与题面格式确定一个已知明文分组（flag 固定前缀恰好 4 字节，如 `flag`，即第一块）。
3. 枚举未知 nibble 的所有组合，构造完整 key，调用题目 `encrypt` 对已知块加密，与密文首块比较。
4. 命中后对完整密文解密，检查明文是否符合 flag 格式；若存在多个候选，用后续分组继续过滤。

## PoC

```python
import itertools

TABLE = "0123456789ABCDEF"
ct = bytes.fromhex(CIPHER_HEX)
KNOWN = b"flag"          # flag 固定前缀的前 4 字节

def encrypt_block(block4, key):   # 直接复用题目 encrypt/process_state，block 大小 4
    ...

for suffix in itertools.product(TABLE, repeat=5):
    key = int("ECB" + "".join(suffix), 16)   # 12bit 已知 + 20bit 爆破
    if encrypt_block(KNOWN, key) == ct[:4]:
        print(hex(key))
        break
```

## 变体与关联

- **未知位数更多**：用 C/OpenSSL/GPU 加速，或利用已知明文的结构（多块、crib-drag）降低搜索。
- **AES 等标准算法部分密钥**：同样的"已知前缀 + 小后缀枚举 + 明文格式校验"，见 [[crypto-aes-partial-key-suffix-bruteforce]]。
- **算法含复杂运算（线性层/位运算混合）**：可把已知明文-密文约束交给 Z3 求解，见 [[ctf-crypto-custom-bitcipher-known-plaintext-z3-key]]。
- **已拿到轮密钥内存**：直接按密钥扩展反推主密钥，见 [[ctf-crypto-custom-block-cipher-roundkey-memory-recovery]]。
- **边界**：若 key 未知部分超过 4 字节且无其他约束，枚举不可行；若只给密文没有已知明文，需先通过 ECB 模式特征/结构猜测明文。

## 检测与防御

- 密钥必须由 CSPRNG 生成并保持完整熵，不要在源码注释、配置文件、日志中留下任何 key 片段。
- 不要在有已知明文格式的场景使用 4 字节分组或无认证加密；使用标准算法与 AEAD。
- 检测：源码/二进制中出现 `int("前缀"+..., 16)`、key 长度与熵不匹配、分组长度过小、加密函数被用于大量短块试探。
