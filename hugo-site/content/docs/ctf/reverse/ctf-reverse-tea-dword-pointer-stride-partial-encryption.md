---
id: ctf-reverse-tea-dword-pointer-stride-partial-encryption
title: TEA 调块指针按 DWORD 下标步进：步长 32 字节只加密首块与 +0x20 块，中段明文直接从比较缓冲区取
type: scenario
domain: ctf
path: ctf/reverse
technique: tea-dword-pointer-stride-partial-encryption
tags:
- ctf
- reverse
- tea
- pointer-arithmetic
- partial-encryption
- dynamic-debugging
- windows-pe
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1135
  verified_at: '2026-12-13T08:43:01+08:00'
  notes: 已对照原文与3张图片核对：Buf1为_DWORD[21]，&Buf1[8*j]步长32字节，5次调用只有偏移0与0x20落在40字节输入内；img02/03动调显示仅首块与+0x20块由明文变密文、中间24字节保持ASCII，与卡内混合密文明文结构一致；flag前缀不含比赛名
url: /docs/ctf/reverse/ctf-reverse-tea-dword-pointer-stride-partial-encryption/
draft: false
kb_aliases:
- TEA 步长 bug
- 只加密首块和最后一块
- '&buf[8*j] 指针步长 32'
- 中间未加密直接取密文
- 混合密文明文比较
---

## 一句话结论

当程序本意是对 40 字节输入按每 8 字节一块做 5 次 TEA，却把块指针写成 `&Buf1[8*j]`（`Buf1` 是 `_DWORD*`）时，实际步长是 32 字节：5 次调用落在偏移 0、0x20、0x40、0x60、0x80，只有前两块落在 40 字节输入内。于是比较缓冲区呈现「首 8 字节密文 + 中间 24 字节明文 + 末 8 字节密文」的混合结构；解密只需 TEA 逆变换首尾两块，中段直接按明文读取拼接。

## 原理

- **C 指针算术陷阱**：`Buf1` 声明为 `_DWORD Buf1[21]`，`&Buf1[8*j]` 的偏移是 `8*j*sizeof(DWORD)=32*j`，而不是直觉的 `8*j` 字节。循环 `for (j=0;j<5;++j)` 本意覆盖 5 个 8 字节块（40 字节），实际访问偏移 0、32、64、96、128。
- **只有两块在输入范围内**：输入长度 40 字节（0x28），偏移 0 与 32 的首尾两块被 TEA 加密；偏移 64 及以后已越过比较区域（甚至越过 memset 的 0x40 范围），对 `memcmp(Buf1, target, 0x28)` 的结果没有影响。
- **比较对象是混合缓冲区**：目标是 40 字节常量，其中只有偏移 0-7 与 32-39 是密文（动态调试可见 0x85336DD3/0x2A7A7C3B 与 0xFBEE8EA2/0xC9B65CCE），中间 24 字节保存的是明文 ASCII（如 `d0b8 69d4 b3cd 87e3 726d 364c` 等）。
- **为什么会误判**：按「5 块全加密」写解密脚本，会把中间明文块也当密文做 TEA 逆变换，输出乱码；只有首尾正确。正确做法是先动态调试确认哪些字节在加密前后发生变化，再分别处理。
- **恢复规则**：密文块 0 与块 4 用 TEA 解密；块 1-3（偏移 8-31）直接使用目标常量中的原字节；按偏移顺序拼接即得完整明文。

## 触发条件

- 目标为 CTF RE 题，出现 TEA/XTEA 类轮函数与固定 key，但输入长度大于单块且只观察到部分块被加密。
- 反编译代码里块指针使用元素下标（如 `_DWORD*` 的 `[8*j]`、`[k*i]`）而不是字节偏移或按 8 字节步进的指针。
- 有比较用的常量缓冲区（`memcmp`/`strcmp`），且能通过动调观察加密前后的内存。

## 利用步骤

1. 识别 TEA 轮函数与 key；记录输入长度与循环次数，计算每次调用的实际字节偏移：`下标 * sizeof(元素类型)`。
2. 在加密调用前后下断点，dump 输入缓冲区与最终比较常量，逐字节对比哪些位置发生变化（本例仅偏移 0-7 与 32-39）。
3. 对发生变化的 8 字节块做 TEA 逆变换（32 轮、sum=delta*32 递减）；未变化区域直接取常量中的原字节。
4. 按偏移顺序拼接：`dec(block0) + target[8:32] + dec(block4)`，得到明文并校验格式。
5. 若解密结果仍异常，检查 key 的字节序、TEA 变体（delta、轮数、sum 更新时机）与块顺序。

## PoC

```c
// 反编译片段（关键 bug）：Buf1 为 _DWORD*，&Buf1[8*j] 实际步长 32 字节
for (j = 0; j < 5; ++j)
    tea_encrypt(&Buf1[8 * j], key);          // 偏移 0,32,64,96,128
if (memcmp(Buf1, target, 0x28)) fail();      // 只比较前 40 字节
```

```c
// 恢复：首尾块 TEA 解密，中段直接取目标常量
uint32_t key[4] = {2, 0, 2, 4};
uint32_t blocks[2][2] = {
    {0x85336DD3, 0x2A7A7C3B},                // 偏移 0 的密文
    {0xFBEE8EA2, 0xC9B65CCE}                 // 偏移 32 的密文
};
for (int b = 0; b < 2; b++) tea_decrypt(blocks[b], key);
// 输出：blocks[0] 小端 8 字节 + target[8:32] 原样 24 字节 + blocks[1] 小端 8 字节
```

（文中最终得到形如 `前缀{e8b0d4d9...9953a1}` 的 40 字节明文，即首尾经 TEA 解密、中段为常量中的明文 ASCII。）

## 变体与关联

- 变体：步长错误也可能来自 `int*`/`long*` 下标、`i*8` 与 `i*sizeof(T)` 混用、结构体数组指针递增；表现都是「只处理了部分块或越界处理」。
- 变体：全部块都被加密但循环次数/轮数被修改，需按实际轮数逆推。
- 关联：TEA 家族识别与魔改 delta/轮数的卡、部分块加密后链式 XOR 的卡；本卡区别是加密范围由指针步长 bug 决定，中段根本没有进入密文。
- 边界：若编译器把 `&Buf1[8*j]` 优化成按字节访问或循环被展开且范围不同，需以实际汇编与动调为准。

## 检测与防御

- CTF/审计：看到指针下标取块时先算 `下标 × sizeof(元素类型)`，与预期字节步长对比；加密函数调用后动调比对内存变化范围。
- 开发侧：块加密使用 `uint8_t*` 或显式 `i*BLOCK_SIZE` 计算偏移；对缓冲区长度与循环上界做静态断言。
- 分析侧：不要假定「调用了加密函数 = 所有数据都被加密」；解密前先用已知明文/结构验证加密覆盖范围。
