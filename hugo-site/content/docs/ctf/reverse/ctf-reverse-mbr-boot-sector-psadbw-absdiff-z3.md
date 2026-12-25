---
id: ctf-reverse-mbr-boot-sector-psadbw-absdiff-z3
title: DOS/MBR 引导扇区逆向：psadbw 绝对差和校验用 z3 建模，逐轮清零第 i 与 i+8 字节分离高低 8 字节约束，解出 16 字符后按 [12:]+[8:12]+[:8] 三段重排还原 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: mbr-boot-sector-psadbw-absolute-difference-z3
tags:
- ctf
- reverse
- z3
- psadbw
- sse
- mbr
- boot-sector
- constraint-solving
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1442
  verified_at: '2026-12-20T22:37:43+08:00'
  notes: 已对照原文脚本核对：file 识别 DOS/MBR boot sector、8 组 (high,low) 期望对反序 [::-1]、_xmm5s[0] 为 16 字节机器码、_xmm5s[1:] 由前一对小端打包、xmm2[i] 与 xmm2[i+8] 置 0 后 psadbw 绝对差和约束、flag[12:]+flag[8:12]+flag[:8] 重排均与原文一致；已删除 PoC 中的 flag 前缀格式串（改为输出 16 字符明文）；原文无图片，未给受影响版本，cve=[]。
url: /docs/ctf/reverse/ctf-reverse-mbr-boot-sector-psadbw-absdiff-z3/
draft: false
kb_aliases:
- MBR 引导扇区逆向
- DOS/MBR boot sector 逆向
- psadbw 约束求解
- psadbw z3 绝对差和
- 引导扇区 16 字节分块校验
- 解出后按 [12:]+[8:12]+[:8] 三段重排
---

## 一句话结论

`file` 识别为 `DOS/MBR boot sector` 的引导扇区程序（提示串 `== ENTER FLAG ==`、`CORRECT!`、`!! WRONG FLAG !!`），输入 flag 的 16 个字符会被 SSE 指令 `psadbw`（16 字节分两组求绝对差之和）校验：8 轮里每轮把候选的第 i 与第 i+8 字节清零后与一个 16 字节向量比对高低两组的和。把 16 组"绝对差和 == 期望值"写成 z3 整数约束（31..126），解出的 16 个字符再按 `flag[12:] + flag[8:12] + flag[:8]` 重排即得最终 flag。

## 原理

- **题型识别**：`file main.bin` → `DOS/MBR boot sector`；`strings` 可见 `flag`、`== ENTER FLAG ==`、`CORRECT!`、`!! WRONG FLAG !!`。引导扇区是 16 位实模式代码，没有常规 ELF/PE 结构；原文按同类引导扇区题的经验直接调试/读脚本。
- **`psadbw` 语义**：`PSADBW xmm1, xmm2` 把 16 字节切成前 8 与后 8 两组，各自算 8 个 8 位无符号**绝对差之和**并输出两个 16 位结果：
  前组 `Σ_{j=0..7} |xmm1[j] − xmm2[j]|`、后组 `Σ_{j=0..7} |xmm1[8+j] − xmm2[8+j]|`。
- **约束拆解**：校验共 8 轮（i = 0..7）。第 i 轮取候选 16 字符做 `xmm2`，并把 `xmm2[i]` 与 `xmm2[i+8]` 置 0，再与第 i 个 16 字节向量 `xmm5` 做 psadbw，两组和分别与期望对 `(high, low)` 比较。这样每轮给出 2 个"除被清零字节外"的绝对差和方程，8 轮共 16 个方程对应 16 个未知字符，联合可解。
- **常量与期望数组（原文脚本硬编码）**：`_results` 为 8 个 16 位对 `(0x02dd,0x02f6),(0x02dc,0x02e8),(0x02d8,0x02ed),(0x02ce,0x02e2),(0x02c4,0x02e2),(0x02d4,0x02db),(0x02d9,0x02cd),(0x0311,0x0304)`，脚本对它取 `[::-1]` 反序；`_xmm5s[0]` 是 16 字节 `b8 13 00 cd 10 0f 20 c0 83 e0 fb 83 c8 02 0f 22`（一段 16 位实模式/保护模式切换的机器码），其余 `_xmm5s[1..7]` 由相邻 `_results` 对各自打包成两个小端 QWORD（`struct.pack('<Q', high) + struct.pack('<Q', low)`）得到——即每轮的比较向量取自前一轮期望值。
- **z3 建模**：16 个字符各建一个 `Int`（变量名 `flag00..flag15`），约束 `30 < c < 127`；每轮 `xmm2 = 16 个变量`，把 `xmm2[i]`、`xmm2[i+8]` 换成 `IntVal(0)`，加约束 `Σ|…| == results[i][0]` 与 `Σ|…| == results[i][1]`（用 `If(d>=0, d, -d)` 表达绝对值）。
- **还原顺序**：z3 模型按变量下标排序拼出 16 个字符后，原文再 `flag = flag[12:] + flag[8:12] + flag[:8]` 重排（4 + 4 + 8 三段）——说明校验时字符的摆放顺序与最终 flag 不同，直接解出的顺序不是最终顺序。
- **为什么成立**：psadbw 是逐字节可计算函数，未知量只有 16 个 8 位字符且限定在可打印区间，方程数足够；绝对差和非线性但规模很小，z3 可直接求解。原文脚本未展开汇编中"每轮向量/清零位置"与上述硬编码数组的对应过程。

## 触发条件

- 目标被识别为 `DOS/MBR boot sector`，带 flag 输入与对错提示；
- 校验使用 SSE `psadbw`（或同类"绝对差之和"指令）比较 16 字节输入；
- 期望值数组（16 位对）与各轮比较向量（16 字节）可从二进制/调试直接读出；
- 可运行 z3 求解 16 个整数的绝对值约束。

## 利用步骤

1. `file` + `strings` 确认引导扇区与提示串；调试（qemu/bochs/gdb 或静态）定位 psadbw 校验，读出 8 个 16 位期望对 `_results` 与每轮 16 字节向量 `_xmm5s`。
2. 按原文：`_results` 反序 `[::-1]`；`_xmm5s[0]` 为那段 16 字节代码，`_xmm5s[1:]` 由 `_results[:-1]` 每对 `(h, l)` 打包成两个小端 QWORD 生成。
3. z3 建 16 个 `Int`，约束 30 < c < 127。
4. 对 i = 0..7：`xmm2 = 16 个变量`，`xmm2[i] = 0`、`xmm2[i+8] = 0`；加约束前 8 字节绝对差和 == `results[i][0]`、后 8 字节绝对差和 == `results[i][1]`。
5. `s.check()` 取模型，按 `flagNN` 下标排序拼 16 字符，再 `flag[12:] + flag[8:12] + flag[:8]` 重排，得到 16 字符明文内容。

## PoC

```python
from z3 import *
import struct

results = [(0x02dd,0x02f6),(0x02dc,0x02e8),(0x02d8,0x02ed),(0x02ce,0x02e2),
           (0x02c4,0x02e2),(0x02d4,0x02db),(0x02d9,0x02cd),(0x0311,0x0304)][::-1]
xmm5s = [[0xb8,0x13,0x00,0xcd,0x10,0x0f,0x20,0xc0,0x83,0xe0,0xfb,0x83,0xc8,0x02,0x0f,0x22]]
for h, l in results[:-1]:                       # 每轮比较向量 = 前一个期望对的小端打包
    xmm5s.append(list(struct.pack('<Q', h) + struct.pack('<Q', l)))

s = Solver()
f = [Int('flag%02d' % i) for i in range(16)]
for c in f: s.add(c > 30, c < 127)
absd = lambda a, b: If(a - b >= 0, a - b, b - a)
for i in range(8):
    x5 = [IntVal(x) for x in xmm5s[i]]
    x2 = list(f); x2[i] = IntVal(0); x2[i+8] = IntVal(0)
    high = Sum([absd(x5[j], x2[j])     for j in range(8)])
    low  = Sum([absd(x5[8+j], x2[8+j]) for j in range(8)])
    s.add(high == results[i][0], low == results[i][1])
assert s.check() == sat
m = s.model()
flag = ''.join(chr(m[f[i]].as_long()) for i in range(16))
flag = flag[12:] + flag[8:12] + flag[:8]       # 原文重排：[12:]+[8:12]+[:8]
print(flag)   # 16 字符明文内容
```

## 变体与关联

- 关联：[[ctf-reverse-z3-constraint-equation-solve]]、[[ctf-reverse-z3-bitvec-popcount-splitmix64]]——z3 直接建模逆向校验的其他形态（本题的无符号绝对差和非线性，适合 `Int` + `If`）。
- 关联：[[ctf-reverse-bios-rom-qemu-gdb-dump-xor-remote-bitflip]]——同为 BIOS/固件层的逆向分析。
- 变体：校验指令可换成 `psadbw`/`pmaddwd`/`paddw` 等其他 SSE 组合；也可改用 `BitVec8` 并加无符号范围约束；若不拆 8 轮就整体建模，需按汇编确认清零/比较细节。
- 边界：原文未给出反汇编与校验代码，`_results`/`_xmm5s` 的由来以题解脚本为准；原文最终输出 16 字符明文内容，未经本地复跑。

## 检测与防御

- CTF 题型技巧；工程上不要把校验逻辑做成"小未知量 + 可建模指令"的弱约束（psadbw 绝对差和是可逆的），flag 本身也不应能在二进制中被方程求解恢复。
- 检测（题目分析）：`file` 见 `DOS/MBR boot sector` 时优先用 qemu/bochs 运行或 IDA 按 16-bit 段反汇编；识别 `psadbw` 比较后可用 z3 的整数绝对值建模。
