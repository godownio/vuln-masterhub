---
id: tools-ida-processor-module-custom-isa-reverse
title: 自定义指令集 binary 附带一个 DLL：识别为 IDA 处理器模块（processor_t/LPH）放入 procs，再逆 notify 的 ana/emu/out 还原指令语义
type: scenario
domain: tools
path: tools/ida
technique: ida-processor-module-custom-isa-reverse
tags:
- ida
- processor-module
- custom-isa
- reverse-engineering
- lph
- processor_t
- ana
- emu
- instruction-semantics
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1340
  verified_at: '2026-12-17T01:20:03+08:00'
  notes: V1340 已对照原文全文与 9 张截图核对：LPH/processor_t 结构、procs 安装后 Processor type 出现自定义项、占位符反汇编、insn_t/op_t、ana 的 itype=(codes>>0xC)&0x1F 与 case 0x1F 位域、emu 的 TouchArg/_bittest 与 case 0xB/0x1F、out 的 op%d 均与原文/截图一致；domain=tools 与 path tools/ida 一致（主会话修正确认）；已删除原文未出现的 0x1C 位偏移。原文未给受影响版本。未实机复现。
url: /docs/tools/ida/tools-ida-processor-module-custom-isa-reverse/
draft: false
kb_aliases:
- IDA 处理器模块逆向
- processor_t LPH
- IDA processor module
- ana emu out 指令语义
- 自定义 ISA 反汇编模块
---

## 一句话结论

拿到一个未知架构的 binary 和一个配套 DLL 时，可先用 `LPH` / `processor_t` 等特征识别出该 DLL 是 IDA 的处理器模块：放入 IDA 的 `procs/` 目录后打开 binary 即可多出一个自定义 Processor type 直接反汇编；要理解被替换成占位符的指令，就逆模块里的 notify 分发——case A 是 ana（分析器，填操作数类型）、case B 是 emu（模拟器，改操作数数值/建交叉引用）、case 0x13 是 out（输出器，打印指令文本）——再由 ana/emu 的 case 推回每条指令的语义。

## 原理

- IDA 处理器模块（processor module）是 IDA SDK 的插件形态：导出 `processor_t` 结构（LPH 符号），含指令/寄存器名表、flags、`notify` 回调等；模块加载后为 IDA 提供新的 "Processor type" 用于反汇编该自定义架构。
- 本类题目会把 LPH 的多数成员与寄存器/指令名改成占位符（原文里全是 6 和下划线），因此反汇编窗口里的指令名、寄存器名都显示为 666/____ 之类；但 `notify` 的分支仍在：
  - case A（`ev_ana_insn`）：分析器 ana，用 `get_bytes` 读 opcode，`insn->itype = (codes >> 0xC) & 0x1F`，再按 itype 的 case 设置 `insn->Operands[i].type`、`dtype`、`phrase.reg`、`addr.addr` 等，决定每条指令操作数的种类。
  - case B（`ev_emu_insn`）：模拟器 emu，按操作数类型模拟执行、修改操作数值，并经 `TouchArg` 等建交叉引用（用 `_bittest(feature, …)` 判断各操作数是否要建引用）；文中一个很长的 `sub_1800026E0` switch 负责把算出的值写回寄存器。
  - case 0x13：输出器 out，出现 `"op%d"` 格式串，把指令打印到反汇编窗口。
- 指令位域由 ana 与 emu 两处对照得出：`itype = opcode >> 0xC & 0x1F` 是 1..31 的指令编号；`(codes >> 0x13) & 3`、`(codes >> 0x11) & 3` 等是操作数 dtype/类型选择；`(codes >> 0x16/0x1B/22) & 0x1F` 是寄存器编号；地址型操作数取 `codes & 0xFFF`。`op_t`/`insn_t` 结构以 IDA SDK 文档为准（可用 IDA 的 Local Types 导入）。
- 例：第一条指令 8 字节（ana 里只有 case 0xB 读 8 字节），ana 把立即数与 0x46544330 异或，emu 的 case B 把操作数 1 的值赋给操作数 0 → `li R_dst, imm`；`opcode=00D3F247` → itype `(0xD3F247>>12)&0x1F = 0x1F`(31)，`Operands[1].phrase.reg = (codes >> 22) & 0x1F` → R3，emu case 0x1F 对 `Operands[1].addr.addr` 调 `get_byte/get_word/get_dword`（由 dtype 选）→ load；store 与之相反（把操作数 0 存到操作数 1 的地址）；还可见 add/sub/nor/cmp（其中一种 cmp 按字符串比较，"2">"1000"）、exchange 等。
- 语义还原后可在 hex editor 里把 DLL 的指令名/寄存器名改回可读文本（如 R0..R39），IDA 即可输出可读汇编。

## 触发条件

- 目标 binary 是未知指令集，IDA 打开只显示为 binary/data，按 C 也反汇编不出正常指令。
- 同时提供或可找到一个 DLL，其中含 `LPH`/`processor_t`/`notify` 等 IDA SDK 特征。
- 有对应或相近版本的 IDA Pro；模块中的指令/寄存器名可以被修改。

## 利用步骤

1. 对 binary/DLL 搜字符串（如重复的 666、`op%d` 等），跟引用找到 `LPH`/`processor_t` 结构，确认这是 IDA 处理器模块（对照 IDA Pro 权威指南 / IDA SDK 文档）。
2. 将 DLL 复制到 IDA 安装目录的 `procs/`（64 位可放 `procs/64`）下，重新打开 binary，在 Processor type 里选择新出现的处理器类型即可反汇编。
3. 在 IDA 中打开 DLL，导入 `insn_t`/`op_t` 等 SDK 结构；找到 LPH 的 `notify`，按 case A/B/0x13 定位 ana、emu、out 三函数。
4. 在 ana 中看 `insn->itype = (codes >> 0xC) & 0x1F` 与各 case 的操作数 type/dtype/reg 位域；在 emu 的长 switch 中看寄存器值的运算与写回，推断每条指令语义（li/load/store/add/sub/nor/cmp/exchange…）。
5. 用 hex editor 把 DLL 中的指令名、寄存器名改成可读名称，让 IDA 反汇编输出可读指令。
6. 用还原出的指令集逆向目标 binary 的算法。

## PoC

```text
DLL 特征：LPH 符号 ; processor_t LPH
放入 IDA procs/ 后，Processor type 下拉框出现自定义处理器项

ana: insn->itype = (codes >> 0xC) & 0x1F;
     switch (itype) { case 0x1F:
         Operands[1].phrase.reg = (codes >> 22) & 0x1F; ... }

emu: case 0x1F: if (Operands[1].type == 2)
         v19 = get_dword(Operands[1].addr.addr);   /* load */

第一条指令：8 字节，imm ^ 0x46544330 赋给操作数 0  → li
```

（无完整可运行 PoC 脚本；原文为手工交互式分析，未给出脚本化还原代码。）

## 变体与关联

- 关联：[[code-analysis-reverse-vm-binary-ninja-custom-isa-architecture-plugin]]（同类问题在 Binary Ninja 上自己写架构插件；本卡是识别/使用/逆向现成的 IDA 处理器模块）。
- 变体：Ghidra Processor 模块同理；也可用 Unicorn 等模拟器辅助验证指令语义。
- 骨架：processor_t/LPH → notify（case A=ana / case B=emu / case 0x13=out）是 IDA 处理器模块的固定结构；指令位域以 ana 与 emu 两处互证为准。
- 边界：若模块把 notify 分支也混淆、或指令编码不按固定位域，需结合动态执行（调试/模拟）推出语义。

## 检测与防御

- 分析侧：记录从 opcode 位域到指令表的映射并脚本化（IDAPython 读操作数）；修改 DLL 前保留备份。
- 出题侧：若要增加难度，应避免在 DLL 中保留 `LPH`、`op%d` 等明文线索，避免用固定位域编码 itype。
