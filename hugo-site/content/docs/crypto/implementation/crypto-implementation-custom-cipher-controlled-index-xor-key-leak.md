---
id: crypto-implementation-custom-cipher-controlled-index-xor-key-leak
title: 自实现分组密码轮函数中外部参数控制的下标 XOR 写越界改写密钥，加密输出即密钥
type: scenario
domain: crypto
path: crypto/implementation
technique: custom-cipher-controlled-index-xor-key-corruption-leak
tags:
- crypto
- implementation
- block-cipher
- out-of-bounds-write
- key-leak
- controlled-index
- aes
cve: []
severity: high
confidence: low
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1254
  verified_at: '2026-12-14T14:32:18+08:00'
  notes: 已对照原文核对：轮函数 state[idx]^=val、解密覆盖参数、加密输出等于 key 的现象与原文一致；原文机制描述简略，confidence 保持 low。
url: /docs/crypto/implementation/crypto-implementation-custom-cipher-controlled-index-xor-key-leak/
draft: false
kb_aliases:
- 轮函数可控下标
- state[v7] ^= v8
- 解密参数覆盖
- 密钥改写泄露
- 密文等于密钥
- 自实现 AES 密钥泄漏
---

## 一句话结论

自实现 AES 风格分组密码在轮函数中插入了 `state[v7] ^= v8`，其中 v7/v8 来自加解密函数参数，而解密路径允许输入覆盖这两个参数；构造越界下标（原文调试时 `rax=0x20`）让 XOR 写到 16 字节状态块之外、改写相邻的密钥指针/密钥数据，之后对同一明文加密并把被改写的密钥当结果输出，攻击者据此拿到密钥并通过后续校验。

## 原理

- **轮函数越界写**：正常轮函数只应在 16 字节 state 内操作；`v15[v7] ^= v8` 直接用外部参数作下标且没有边界检查，下标越过 state 后会写到栈上相邻变量。
- **参数可被输入覆盖**：原文指出 v7、v8 是传进来的参数，而解密函数里可以覆盖这两个值；攻击者用特定密文块控制下标与异或值。
- **密钥被改写并泄漏**：调试时写入位置为 `[rdx+rax]`（rdx 为 state 基址，rax=0x20），栈上该位置指向 key 相关区域；后续轮次与密钥的运算把 key 改写，程序最后把加密结果输出，输出内容与 key 相同（原文观察），于是密钥被直接读出。
- **为什么需要加密同一明文两次**：原文经验是同一字符串加密两次后输出才稳定等于密钥；具体与状态/密钥改写时序有关，原文未展开。
- **为什么成立**：自定义密码实现把「控制参数」和「状态数据」放在同一可被输入影响的路径上，缺少边界检查，内存安全缺陷直接转化为密钥泄漏。

## 触发条件

- 目标使用自实现分组密码（非标准库），轮函数中存在由函数参数控制的下标写（形如 `state[idx] ^= val`）。
- 解密接口可以把攻击者输入写入这些参数（原文：解密函数可覆盖 v7/v8）。
- 服务把加密结果返回给攻击者，且密钥与 state 在栈上相邻或可通过越界写触及。
- 具体布局依赖编译选项与调用栈，需要按实际二进制调整下标与载荷。

## 利用步骤

1. 逆向/审计加解密函数，定位轮函数中的 `state[idx] ^= val`，确认 idx/val 的来源与解密路径能否覆盖。
2. 通过调试（gdb）确认越界写下标（原文为 0x20）及写入位置与 key 的关系。
3. 构造解密输入：两段相同的 16 字节块作为第一组载荷，另两段相同块作为第二组载荷，使参数被覆盖成目标值。
4. 对同一明文加密两次，从返回的加密结果中读出密钥。
5. 用该密钥通过口令校验/解密后续数据，拿到 flag。

## PoC

原文脚本要点（Python 2 语法，未在本机重放）：

```text
e -> 00*16                                   # 加密空块
e -> cafebabedeadbeefcafebabedeadbeef        # 加密已知块
d -> 5658a9ced4f5415d3e85e2e879d46440 (x2)    # 解密载荷1：两段相同块
     bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb (x2)    # 解密载荷2：两段相同块
e -> cafebabedeadbeefcafebabedeadbeef        # 再次加密同一明文
   <- 返回内容与 key 相同                      # 读出密钥
s -> key                                      # 用密钥通过校验，拿到 flag
```

载荷中的具体字节与下标由目标实现决定；原文未给出完整源码，机制按原文描述与调试现象整理，复现需按实际二进制调整。

## 变体与关联

- 变体：若越界写落在密钥指针而非密钥数据上，改写的指针可让后续运算读写攻击者期望的区域；具体效果取决于栈布局。
- 关联：同为「自实现密码实现缺陷导致密钥泄漏」的家族——[[ctf-crypto-aes-int-state-sbox-oob-key-leak]]（int state 造成 sbox 越界读、逆 S 盒泄 key）、[[crypto-implementation-single-round-spn-chosen-plaintext-key-recovery]]（单轮 SPN 选择明文恢复密钥）。
- 边界：使用标准库/带边界检查的实现；解密参数不可被输入覆盖；加密结果不返回或密钥与 state 不相邻。

## 检测与防御

- 检测：审计自实现密码算法中的数组下标（应做范围检查、使用 `uint8_t`/`size_t` 并断言边界）；对加解密接口做畸形输入测试，观察输出是否与密钥相关。
- 防御：使用标准库与认证加密（AEAD）；状态、密钥、控制参数分离，索引前强制范围校验；编译期开启 ASan/UBSan；不要在接口中返回可用于推断密钥的中间结果。
