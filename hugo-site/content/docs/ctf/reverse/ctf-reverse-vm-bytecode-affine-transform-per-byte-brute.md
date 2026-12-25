---
id: ctf-reverse-vm-bytecode-affine-transform-per-byte-brute
title: 三寄存器虚拟机字节码题：输入长 0x1C，逐字节经 ((ch*0x3f)+0x78)%0x80 仿射变换后与常量数组比对，枚举可打印字符即可还原
type: scenario
domain: ctf
path: ctf/reverse
technique: vm-bytecode-affine-transform-per-byte-brute
tags:
- ctf
- reverse
- vm
- bytecode
- affine
- brute-force
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1396
  verified_at: '2026-12-19T22:48:54+08:00'
  notes: 已对照原文脚本核对 0x603080 bytecode、((ch*0x3f)+c)%0x80 仿射变换与反转常量数组；+0x78/+0x7B 差异已在卡内注明；原文未给受影响版本
url: /docs/ctf/reverse/ctf-reverse-vm-bytecode-affine-transform-per-byte-brute/
draft: false
kb_aliases:
- VM 字节码逆向
- 仿射变换逐字节爆破
- 虚拟机校验逆向
- 0x3f 乘法取模 0x80 逆向
- 三寄存器 VM 反汇编
---

## 一句话结论

一道 VM 题：数据段 0x603080 起是三段 bytecode，`sub_4009D2` 依次解释三段，`sub_401722`/`sub_4017C2` 负责寄存器赋值与还原，`sub_401502` 是操作函数；梳理字节码语义后可知校验为「输入长度 == 0x1C；每个字符 `ch → ((ch*0x3f)+0x78) % 0x80`；与 28 字节常量数组逐一比较」。变换是逐字节独立的仿射函数，直接在可打印字符集里枚举 `j` 使 `((j*0x3f)+0x78)%0x80 == a[i]` 即可逐位反弹出输入。

## 原理

- **VM 结构**：三段 bytecode（0x603080 起）+ 若干个虚拟机寄存器；`sub_401722`/`sub_4017C2` 成对出现做「取寄存器值 / 写回」，主循环 `sub_401502` 按操作码分派。把三段字节码逐条翻译后，语义只剩三步校验。
- **校验 1（长度）**：计算输入长度，要求等于 0x1C（28）。
- **校验 2（逐字节仿射）**：对每个字符 `ch` 做 `ch = ((ch*0x3f) + 0x78) % 0x80`——乘 0x3f 后模 0x80：因 0x3f 与 0x80 互素（0x3f 是奇数），这是 7-bit 空间上的双射（每字节独立、无前后依赖）。
- **校验 3（常量比较）**：变换结果与 28 字节常量数组逐项比较；由于每字节独立，对第 i 位直接枚举 `j∈[0,0x7F)` 使等式成立即可，无需真正逆出乘法逆元。
- **口径注意**：原文正文写变换为 `+0x78`，但给出的爆破脚本用 `+0x7B` 且先把常量数组 `a.reverse()` 再按逆序逐位求 `j`（说明常量数组在内存里的存放顺序与输入顺序相反、或正文常量抄写偏差）；复现以脚本（`a.reverse()` + `0x7B`）为准。

## 触发条件

- 逆向题给出自定义 VM / 字节码解释器，且最终校验可化简为逐字节独立变换 + 常量比较；
- 常量数组可 dump，变换参数（乘数、加数、模）能从 `sub_401502` 分派逻辑或寄存器赋值中读出。

## 利用步骤

1. 定位 bytecode 基址（0x603080）与解释器入口 `sub_4009D2`，读三段各自负责的语义。
2. 整理 `sub_401502` 的操作码分派，把 bytecode 手工/脚本翻译：长度检查、`((ch*0x3f)+c)%0x80`、常量比较。
3. dump 28 字节常量数组 `a`（原文脚本 `a.reverse()` 后再用）。
4. 对每位枚举 `j`，解 `((j*0x3f)+0x7B)%0x80 == a[i]`，拼出 28 字符。

## PoC

```python
a = [0x3E,0x1A,0x56,0x0D,0x52,0x13,0x58,0x5A,0x6E,0x5C,0x0F,0x5A,0x46,0x07,0x09,0x52,
     0x25,0x5C,0x4C,0x0A,0x0A,0x56,0x33,0x40,0x15,0x07,0x58,0x0F]
a.reverse()                       # 常量按输入逆序存放
b = [0] * 28
for i in range(28):
    for j in range(0x7F):
        if ((j * 0x3f) + 0x7B) % 0x80 == a[i]:
            b[i] = j
print(''.join(chr(x) for x in b))
```

## 变体与关联

- 关联：[[ctf-reverse-3d-maze-dual-map-sliding-dfs]]、[[ctf-reverse-basic-vm-triplet-opcode-invert-or-z3-forward]]（VM 字节码族）。
- 变体：若变换是 `ch*0x3f % 0x80` 的线性置换，可直接求乘数在 mod 0x80 下的逆元（0x3f 与 0x80 互素且 0x3f² ≡ 1 mod 0x80，逆元就是自身）而非枚举；若带前后依赖（滚动异或等）则要改为 z3/angr 或逐字节序贯枚举。

## 检测与防御

- **出题/防护**：VM 校验不要用逐字节独立、可观察的简单仿射变换；把字符位置与前后字符耦合（如流式 XOR/CRC）可显著提高爆破成本；Bytecode 加密/虚拟化指令集以增大语义还原难度。
- **分析侧**：先找比较点与常量数组，再反推每段的变换；注意常量数组顺序与输入顺序是否一致。
