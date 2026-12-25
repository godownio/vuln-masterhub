---
id: ctf-reverse-gba-rom-radare2-print-func-patch-xor-single-byte-bruteforce
title: GBA ROM 逆向：radare2 按字符串交叉引用定位打印函数并用补丁验证，找到 %c 输出循环后发现逐字符 = 常量串 XOR 手柄输入单字节，256 爆破还原 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: gba-rom-radare2-print-func-xor-single-byte-bruteforce
tags:
- ctf
- reverse
- gba
- arm
- radare2
- emulator
- xor
- bruteforce
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1422
  verified_at: '2026-12-20T11:52:37+08:00'
  notes: 已对照原文核对：izz 找字符串(0xa32)、pd 找引用(0x8a6)、patch 验证打印函数 fcn.000012f8、axt 找 %c 调用点(0x5a6)、0x52a 循环常量串 XOR 手柄单字节、256 爆破流程均与原文一致；原文图片未下载、地址与常量串取自原文文字，confidence=medium 合理；未本机复现
url: /docs/ctf/reverse/ctf-reverse-gba-rom-radare2-print-func-patch-xor-single-byte-bruteforce/
draft: false
kb_aliases:
- GBA ROM 逆向
- VisualBoyAdvance-M 调试
- radare2 GBA ROM
- axt 交叉引用定位打印函数
- patch 验证打印函数
- XOR 单字节爆破
---

## 一句话结论

GBA ROM（ARM7TDMI，ARM/Thumb 混合）没有标准 ELF 符号时，可用"模拟器运行 + radare2 静态"配合推进：`izz` 搜 ROM 中的特征字符串→`pd` 找引用→`axt` 找函数交叉引用，定位到反复被调用的打印函数，patch 掉调用后重跑模拟器即可确认其作用；顺藤摸瓜找到以 `"%c"` 为格式串的输出循环，发现每个输出字符 = ROM 内置常量串字节 XOR 手柄输入字节——输入只有 1 个字节，0–255 爆破即得 flag。

## 原理

- **GBA 逆向的起点**：GBA 卡带镜像（.gba）是 ARM7TDMI 的 ARM/Thumb 代码，没有常规 PE/ELF 的导入表；可先用 VisualBoyAdvance-M 等 GBA 模拟器跑起来看行为，再用 radare2 分析。
- **字符串交叉引用定位核心逻辑**：`izz~<关键词>` 列出 ROM 内字符串及偏移（原文在 0xa32 找到一句提示性字符串）；`pd <长度>~<偏移>` 找引用该地址的指令（原文 0x8a6 处 `ld de, 0x0a32`）；`axt @ <函数地址>` 列出所有调用该函数的点。
- **确认打印函数**：把可疑调用 patch 成不执行（或直接删掉 call）后重跑模拟器，若本来会显示的文字消失，就证实它是打印/显示函数（原文 fcn.000012f8）。
- **找到真正的校验输出**：在它的调用点中找一个以 `"%c"` 为参数的调用（在循环里逐个字符输出）；该循环输出的是 `常量串[i] XOR 手柄输入字节`——手柄输入只有 1 字节，枚举 0–255 拿到可读 flag。
- **为什么能爆破**：校验不是一个长序列的输入，而是 1 字节 ⊕ 常量串后直接当结果展示；输出是否可读是最直观的筛选 oracle。

## 触发条件

- 拿到 GBA ROM 镜像（.gba）；有 GBA 模拟器与 radare2（或 IDA 的 ARM 支持）。
- 题面提示与"显示/打印"相关；ROM 内含可搜索的字符串或固定 print 函数。
- 校验依赖的输入空间很小（单字节），可全量枚举。

## 利用步骤

1. 用 VisualBoyAdvance-M 运行 ROM，看初始画面（很可能只有一张图，没有输入点）。
2. radare2 打开 ROM：`izz~<关键词>` 找字符串（原文偏移 0xa32）；`pd 2048~a32` 找到引用它的代码（0x8a6 附近 `ld de, 0x0a32; push de; call 0x12f8`）。
3. 假定 `0x12f8` 是打印函数：patch 该 call 后重跑模拟器验证文字消失；`axt @ 0x12f8` 找其它调用点，其中一个传入 `"%c"`（原文 0x5a6）。
4. 分析它的外层函数（原文 0x52a）：循环 `show("%c", b)`，`b = 常量串[i] XOR 手柄字节`（常量串如 `"A|v}\x00m\x09Sh^ewzYR\x0dT\x09eohvG"`）。
5. 枚举手柄字节 0..255，对常量串逐字节异或，检出可读文本/flag 格式即得答案。

## PoC

还原校验逻辑（按原文描述整理，非原文脚本）：

```python
const = b"A|v}\x00m\x09Sh^ewzYR\x0dT\x09eohvG"   # 原文 ROM 中的常量串
for b in range(256):
    out = bytes(c ^ b for c in const)
    if b"{" in out and sum(32 <= x < 127 for x in out) > len(out) * 0.9:
        print(hex(b), out)   # 可读且形如 flag 格式的输出即答案
```

radare2 关键命令（原文流程）：

```text
izz~<关键词>            ; 列出字符串及偏移
pd 2048~a32             ; 在引用区查看引用 0xa32 的指令
axt @ fcn.000012f8      ; 该函数所有交叉引用（找到 "%c" 调用点）
```

说明：原文为 GBA ROM 题目，文中只给了模拟器截图与外链图片（本地未下载），以上地址（0xa32/0x8a6/0x12f8/0x52a/0x5a6）与常量串取自原文文字；未在本机复现。

## 变体与关联

- 关联：[[ctf-reverse-gameboy-rom-ida-z80-bgb-compare-breakpoint-flag]]（初代 Game Boy / z80 的同类 ROM 逆向：IDA 选 z80、bgb 断点）、[[ctf-reverse-gba-dma-boolean-circuit-unary-input]]（GBA ROM 用 DMA 做布尔门电路的另一种校验）。
- 变体：ARM/Thumb 指令集切换需在 r2 里 `e asm.cpu`/`ahb` 等处理；无字符串时从 VBlank/中断向量或按键读取函数（`KEYINPUT` 寄存器 0x04000130）反向定位。
- 变体：若输出不直接展示，可用模拟器内存搜索（Cheat/内存查看器）或写脚本批量跑状态。
- 边界：校验输入不是单字节、需要与 ROM 多次交互时，本爆破法不适用，需照常逆向完整校验算法。

## 检测与防御

- CTF/逆向方法视角：GBA ROM 先查 strings/交叉引用定位 print 再逆推校验，尽量用"patch 验证"减少误判。
- CTF 之外的现实意义：老掌机固件、嵌入式 ROM 同样无符号表，可用"模拟器 + 字符串交叉引用 + 补丁验证"这套流程做剥离固件的功能定位；但这类硬件 ROM 通常无安全敏感逻辑，本卡主要用于逆向训练。
