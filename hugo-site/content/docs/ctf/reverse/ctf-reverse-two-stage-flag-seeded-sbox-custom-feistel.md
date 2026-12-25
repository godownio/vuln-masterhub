---
id: ctf-reverse-two-stage-flag-seeded-sbox-custom-feistel
title: 两段式校验逆向：第一段 flag 作 init 种子生成 4×256 盒表，动调 dump 后按 Feistel 链反推第二段自定义盒加密
type: scenario
domain: ctf
path: ctf/reverse
technique: two-stage-flag-seeded-sbox-feistel-inverse
tags:
- ctf
- reverse
- sbox
- xxtea
- dynamic-debugging
- feistel
- llvm
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1141
  verified_at: '2026-12-13T09:53:06+08:00'
  notes: 已对照原文与4张图核对：DIE 识别 Obfuscator-LLVM、deflat 按地址去平坦化、两段校验结构、魔改 XXTEA（delta 0x11451400/16轮/密钥{11,45,14,777}被改写函数修改）、运行期盒表与 16 轮自定义变换及 exp2 反推均一致；修正 init 执行顺序表述（init 在第一段比较之前执行）；卡片无比赛名与 flag 前缀
url: /docs/ctf/reverse/ctf-reverse-two-stage-flag-seeded-sbox-custom-feistel/
draft: false
kb_aliases:
- 盒表由 flag 初始化
- 动调 dump 加密盒
- 自定义盒加密反推
- 两段 flag 校验
- 盒表 Feistel 链
- 运行期生成 S 盒
---

## 一句话结论

题目做两段校验：第一段 32 字节输入先作为种子传给 `init()` 生成 4 张 256 项盒表，再经魔改 XXTEA（自定义 delta/轮数）加密后与硬编码表比较；校验通过才进入第二段：第二段输入按 8 字节一块做 16 轮自定义变换——`cur = (boxA[b0(+0x300)] + boxB[b1]) ^ (boxC[b2] + boxD[b3]) ^ prev`（prev 为上一轮 cur），轮前后各异或一个常量并交换相邻字。由于盒表运行期才由第一段 flag 生成，必须先解出第一段、在动态调试中 dump 盒表，再按相反顺序逐轮反推还原第二段。

## 原理

- **两段式结构**：`main` 先 `scanf` 第一段 32 字节，`init(input)` 生成盒表，再 `xxtea(input, key)` 加密并与 `byte_40A050` 逐字节比较；命中后 `scanf` 第二段，按 8 字节一块调用 `sub_403A90`（每块 16 轮）变换，结果与 `byte_40A070` 比较。两段之间通过 `init()` 的种子强耦合。
- **第一段：魔改 XXTEA**：MX 轮函数是标准 XXTEA 形式，但 `delta = 0x11451400`（非 `0x9E3779B9`）、轮数固定 16（非 `6 + 52/n`），密钥 `{11,45,14,777}` 还被另一个函数改写（需先把该函数去平坦化后取值）。解密时 `sum = 16·delta` 起按逆轮逐块减回即可。
- **盒表运行期生成**：`init()` 用第一段 flag 的字节初始化 `dword_40A100/40A500/40A900/...` 等 256 项表（部分索引还带 `+0x300` 偏移，指向同一数组的第二段区域）。这意味着静态分析无法直接拿到最终盒值，必须先解出第一段 flag 并让程序跑到第二段输入处，再 dump。
- **自定义变换的形状**（反编译还原）：每块两字 `(cur, prev)`：
  1. `cur ^= C0`（初始常量）；
  2. 16 轮：`new = (box1[byte0(cur)+0x300] + box3[byte1(cur)]) ^ (box4[byte2(cur)] + box1[byte3(cur)]) ^ prev`，随后 `prev = old cur`，`cur = new`；
  3. `cur ^= C1`，再与 `prev` 交换。
- **为什么可逆**：每轮输出只由旧 `cur` 的 4 个字节查表和 `prev` 异或得到，旧 `cur` 保留在 `prev` 里。反推时从密文出发先撤销交换与 `C1`，然后逐轮用当前 `cur` 查同一组盒表、与 `prev` 异或回到上一轮，最后撤销 `C0`。
- **LLVM 平坦化配套**：该题主体被 LLVM 控制流平坦化混淆（D810 伪代码化简效果差），用基于 angr 的 deflat 按函数地址逐个恢复（`deflat.py -f <bin> --addr <func>`），单个函数可能耗时半小时，需对 `main`、XXTEA、`sub_403A90`、`init` 等关键函数分别处理。

## 触发条件

- `init()` 在第一段校验之前就以输入为种子生成盒表，但只有第一段 XXTEA 校验通过（或 patch 跳过比较）才会进入第二段输入；盒表值正确依赖第一段输入正确。
- 盒表由第一段 flag 决定，纯静态无法得到可用盒值，必须在动态调试里 dump。
- 第二段长度固定（本例 32 字节 = 4 块，比对表 32 字节）。
- 二进制带 LLVM CFF 混淆时要先恢复控制流才能准确还原轮函数与查找表地址。

## 利用步骤

1. 用 deflat/D810 去掉 `main`、XXTEA、`sub_403A90`、`init` 等函数的平坦化，恢复可读伪代码。
2. 识别 XXTEA 魔改（delta `0x11451400`、16 轮、密钥 `{11,45,14,777}` 且被另一函数改写），按逆轮写 exp 解出第一段 flag。
3. 动态调试：输入第一段 flag 让 `init()` 跑完，在第二次 `scanf` 前 dump 四张盒表（注意带 `+0x300` 偏移的第二区域）。
4. 按变换逆序写解密脚本：交换回两字 → XOR 轮后常量 → 16 轮逐轮反推（用当前字查盒、与上一轮值异或）→ XOR 初始常量。
5. 拼出第二段 flag，与校验表比对验证。

## PoC

```python
import struct

# 盒表从动态调试 dump（运行期由第一段 flag 初始化）
box1, box2, box3, box4 = load_boxes()          # 各 256 项，必要时含 +0x300 区域

enc = [0x8DF0B770, 0x4B1EB28E, 0x73C65C1C, 0x53DE48FD,
       0x982EDF34, 0xD8229123, 0x90271182, 0x1F4271E7]

for i in range(0, 8, 2):
    enc[i], enc[i+1] = enc[i+1], enc[i]        # 撤销轮后交换
    enc[i+1] ^= 0x243F6BA8                     # 撤销轮后常量
    for _ in range(16):                        # 逐轮反推
        tmp = enc[i]
        enc[i] = enc[i+1]
        enc[i+1] = ((box4[enc[i] & 0xff] + box3[(enc[i] >> 8) & 0xff])
                    ^ (box2[(enc[i] >> 16) & 0xff] + box1[enc[i] >> 24])
                    ^ tmp) & 0xffffffff
    enc[i] ^= 0x125                            # 撤销初始常量

print(b"".join(struct.pack("<I", w) for w in enc))
```

第一段的魔改 XXTEA 解密骨架（`delta=0x11451400`、`rounds=16`、`key={11,45,14,777}`）可参考关联卡中的逆轮实现。

## 变体与关联

- [[ctf-reverse-xxtea-custom-delta-derived-key]]、[[ctf-reverse-modified-xxtea-mx-rounds-4-plus-60-over-n]]：魔改 delta/轮数/派生密钥的 XXTEA 识别与逆轮，本卡第一段即该套路（delta `0x11451400`、轮数固定 16、密钥被改写函数修改）。
- [[ctf-reverse-bytewise-multilayer-sbox-rot-nibble-mod257-inverse]]、[[ctf-reverse-modified-des-sbox-table-replace-decrypt]]：静态 S 盒/盒表替换型加密；本卡的盒表由第一段 flag 在运行期生成，必须先解前段再动调 dump，这是与静态表题的关键差异。
- [[code-analysis-reverse-obfuscation-ollvm-deflat-bss-opaque-predicate-d810]]：deflat/d810 去平坦化流程；本题主体同样被 LLVM CFF 保护，需按函数地址逐个去混淆。
- [[ctf-reverse-keygenme-xtea-self-referential-key-bruteforce]]、[[ctf-crypto-self-referential-key-tea-variant]]：自引用密钥（用输入自身派生 key）的相邻思路，可与本卡“前段 flag 作后段盒种子”对照。
- 变体：盒表可能由多段输入分别初始化、索引偏移可能是 `+0x100/+0x300`、轮数/常量随题目变化；也可用符号执行或约束求解替代动态 dump（当盒初始化逻辑完全可静态化时）。

## 检测与防御

- 出题视角：把后段的盒表/密钥与前段输入强耦合，可以阻止纯静态还原并强制分阶段求解；但盒初始化逻辑若可静态复现，选手也能写脚本直接算盒，可再叠加运行期环境校验提高难度。
- 解题视角：先确认前段校验可绕过，再在 `init` 之后、比对之前下断 dump 全部相关数组；注意区分同一数组的不同索引区域（`+0x300`）与字节序，反推脚本的常量方向写反会导致全错。
