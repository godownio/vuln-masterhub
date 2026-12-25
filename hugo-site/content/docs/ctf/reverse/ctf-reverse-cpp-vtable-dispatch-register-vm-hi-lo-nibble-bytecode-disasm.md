---
id: ctf-reverse-cpp-vtable-dispatch-register-vm-hi-lo-nibble-bytecode-disasm
title: C++ 虚表分发的自定义寄存器 VM 逆向：vtable 槽位即 opcode handler，还原 Vm 结构后写脚本反汇编硬编码字节码（hi/lo 半字节操作数、4 字节大端 push、xor_block 自解密），按 32 位小端比较常量逆序拼 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: cpp-vtable-dispatch-register-vm-nibble-operand-bytecode-disasm
tags:
- ctf
- reverse
- vm
- cpp
- vtable
- opcode
- disassembly
- ida
- struct-recovery
- python
- self-modifying
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1417
  verified_at: '2026-12-20T10:15:42+08:00'
  notes: 已对照原文核对：RE::vftable 槽位顺序、Vm 结构、opcode 长度表 1/2/5/16、hi/lo 半字节拆分、push 4 字节大端、xor_block ^0x66、六段比较常量与 flag 逆序拼接均一致；未复跑
url: /docs/ctf/reverse/ctf-reverse-cpp-vtable-dispatch-register-vm-hi-lo-nibble-bytecode-disasm/
draft: false
kb_aliases:
- C++ 虚表 VM 逆向
- vtable opcode 分派
- RE::vftable 虚拟机
- hi lo 半字节操作数
- xor_block 自修改字节码
- 寄存器 VM 反汇编脚本
---

## 一句话结论

程序把校验逻辑放进一个 C++ 自定义寄存器 VM：`RE` 类虚函数表（`.rdata` 上的 `??_7RE@@6B@`）每个槽位就是一个 opcode handler（`assign_hi`、`get_par_hi`、`inc_ip`、`add_to_hi`、`push`、`pop`、`store`、`j_flag_neg1`、…、`execute_vm`），`execute_vm` 取程序硬编码的字节码数组循环分派。逆向时在 IDA 新建结构体、按槽位把 vtable 函数命名，就能看清 opcode→handler 对应；再按 handler 语义还原 Vm 结构（`vtable`、`reg0-2`、`cnt`、`flag`、`maybe_mem`、`stack`、`ip_ptr`）并写 Python 脚本把字节码反汇编成伪汇编，最后把各段比较的 32 位常量按小端（hex 字符串反转）从后往前拼回 flag。

## 原理

- **定位 VM**：搜字符串找到校验位置；跟进发现校验函数经一个虚表分派到一组小函数（˙`RE::vftable`），`execute_vm` 是执行程序内硬编码一段虚拟机指令的入口——「又是一个虚拟机」。
- **虚表即 opcode 表**：`.rdata:004031CC ??_7RE@@6B@` 起依次是 `assign_hi, get_par_hi, inc_ip, get_par_lo, dec_assign_hi, add_to_hi, subs_to_hi, inc_assign_hi, xor_to_hi, and_to_hi, mul_to_hi, mod_to_hi, push_hi, assign_lo_to_hi, load_to_hi, push, pop, store, j_flag_neg1, j_flag_1, j_not_flag, jmp_bck_cnt, cmp_hi_to_lo, inc_mem_ptr, dec_mem_ptr, xor_block, init_regs, get_res, execute_vm`。命名里 **hi = 目标寄存器编号，lo = 源寄存器编号**。
- **IDA 结构体技巧**：新建结构体，把 vtable 各偏移按顺序命名成上面的函数名；`execute_vm` 里的 `call [reg+offset]` 反编译就会直接显示 `assign_hi`/`add_to_hi` 等名字，一眼看出 opcode 对应哪个 handler，无需逐个猜。
- **Vm 结构**（由 handler 访存偏移还原）：`vtable`(0)、`reg0`(4)、`reg1`(8)、`reg2`(C)、`cnt`(10)、`flag`(14)、`maybe_mem`(18)、`field_1C`(1C)、`stack`(20)、`ip_ptr`(24)。
- **指令格式**（按 opcode 长度表 1/2/5/16 字节）：
  - 1 字节：`inc_mem_ptr`(73)、`dec_mem_ptr`(86)、`return result`(67)；
  - 2 字节：名字带 hi 的指令——第 2 字节高 4 位 = hi、低 4 位 = lo（一条字节塞两个 4 位寄存器号）；其余 2 字节指令操作数是 1 字节立即数/跳转偏移；
  - 5 字节：`push`(79)——后面 4 字节大端立即数；
  - 16 字节：`xor_block`(76)——用 `0x66` 异或后续 15 字节（自修改/加密的字节码段，解完才是明文指令）。
- **opcode 表**（编号 → 名字, 长度）：67 return result(1)、68 j_flag_neg1(2)、69 mod_to_hi(2)、70 load_to_hi(2)、71 xor_to_hi(2)、72 cmp_hi_to_lo(2)、73 inc_mem_ptr(1)、74 and_to_hi(2)、75 j_not_flag(2)、76 xor_block(16)、77 j_flag_1(2)、78 dec_assign_hi(2)、79 push(5)、80 inc_assign_hi(2)、81 assign_lo_to_hi(2)、82 push hi(2)、83 add_to_hi(2)、84 pop hi(2)、85 jmp_bck_cnt(2)、86 dec_mem_ptr(1)、87 store hi(2)、88 mul_to_hi(2)、89 subs_to_hi(2)。
- **校验逻辑（反汇编后）**：
  - 先检查输入是十六进制字符（对 `0x30-0x39`/`0x41-0x46` 的比较与条件跳转，反汇编注释「check hex digits」）；
  - 之后是若干结构相同的块：`push 0x7 / pop hi 3`（cnt=7）→ `xor hi 1` 清零 → 循环 `dec_mem_ptr; load_to_hi; c -= 0x30; 若 c<10 直接用否则 c -= 7; i = (i<<4) + c; jmp_bck_cnt`，把输入按十六进制逐字符解析成整数 → `cmp_hi_to_lo` 与硬编码 32 位常量比较（`0x33b488ac`、`0x4a0b943f`、`0x7c5cdcec`、`0x3929751b`、`0x1ef26b2d`、`0x838db52e`）→ 全部相等才过。
  - **拼 flag**：每个 32 位常量按小端折回字节序（取其 hex 字符串反转）得 8 位 hex 片段，按比较顺序**从后往前**拼得 `E25BD838D2B62FE1B1579293CECDC5C7F349B0A4CA884B33`，包上 `flag{}` 即答案。

## 触发条件

- 拿到一个 C++ 校验程序：静态可见一组虚表函数（`??_7<类>@@6B@`）+ 程序内硬编码字节码数组 + 带 `ip`/`reg` 的 `execute_vm` 循环。
- 输入被当十六进制串按段与常量比较（`flag{}` 内为 hex）。
- 纯静态可解；唯一要注意的是 `xor_block` 要先按规则解密后续字节再反汇编。

## 利用步骤

1. 搜字符串/xref 找校验入口；看虚表（`??_7...@@6B@`）里一串小函数，确认是虚表分派的 VM 解释器。
2. 在 IDA 新建结构体，把 vtable 偏移按序命名成 `assign_hi…execute_vm`，让 `execute_vm` 的反编译显示 handler 名。
3. 逐个 handler 读语义（hi=目标寄存器、lo=源寄存器；`push/pop`、`cmp_hi_to_lo` + `j_flag_*`、`load_to_hi`/`store`、`inc_mem_ptr`/`dec_mem_ptr` 等），据访存偏移还原 Vm 结构布局。
4. 写 Python 反汇编器：opcode 长度表；2 字节带 hi 的指令把操作数拆成 `>>4`/`&0xf`；`push` 取 4 字节大端；`xor_block` 把后续 15 字节 `^= 0x66` 后继续。
5. 读反汇编得到「hex 解析 + 逐段 32 位常量比较」；把每个常量 hex 字符串反转（小端），按比较顺序倒序拼接成 hex flag，加 `flag{}`。

## PoC

```python
code = [79, 0, 0, 0, 47, 85, 5, 84, 48, 70, 0, 71, 34, 72, 2, 75, 51, 73, 79, 0, 0, 0, 70, 84, 16, 72, 1, 77, 39, ...]
opcodes = {
    67: ("return result", 1), 68: ("j_flag_neg1", 2), 69: ("mod_to_hi", 2), 70: ("load_to_hi", 2),
    71: ("xor_to_hi", 2), 72: ("cmp_hi_to_lo", 2), 73: ("inc_mem_ptr", 1), 74: ("and_to_hi", 2),
    75: ("j_not_flag", 2), 76: ("xor_block", 16), 77: ("j_flag_1", 2), 78: ("dec_assign_hi", 2),
    79: ("push", 5), 80: ("inc_assign_hi", 2), 81: ("assign_lo_to_hi", 2), 82: ("push hi", 2),
    83: ("add_to_hi", 2), 84: ("pop hi", 2), 85: ("jmp_bck_cnt", 2), 86: ("dec_mem_ptr", 1),
    87: ("store hi", 2), 88: ("mul_to_hi", 2), 89: ("subs_to_hi", 2),
}
pc = 0
while pc != len(code):
    opcode = code[pc]
    name, length = opcodes[opcode]
    print("%03x\t" % pc, name, end=" ")
    if length == 1:
        print(); pc += 1
    elif length == 2:
        if 'hi' in name:
            print(code[pc+1] >> 4, code[pc+1] & 0xf)   # 高 4 位 = hi(目标寄存器)，低 4 位 = lo(源寄存器)
        else:
            print(hex(code[pc+1]))
        pc += 2
    elif length == 5:
        num = (code[pc+1] << 24) | (code[pc+2] << 16) | (code[pc+3] << 8) | code[pc+4]
        print(hex(num)); pc += 5
    elif length == 16:
        print()
        for i in range(15):
            code[i + pc + 1] ^= 0x66                     # xor_block：解后续 15 字节
        pc += 16
```

```python
# 反汇编里每段比较的 32 位常量 → 小端折回 hex 字符串 → 倒序拼接
consts = [0x33b488ac, 0x4a0b943f, 0x7c5cdcec, 0x3929751b, 0x1ef26b2d, 0x838db52e]
chunks = [f"{c:08x}"[::-1] for c in consts]   # ['ca884b33', 'f349b0a4', 'cecdc5c7', 'b1579293', 'd2b62fe1', 'e25bd838']
print("flag{" + "".join(chunks[::-1]).upper() + "}")
# flag{E25BD838D2B62FE1B1579293CECDC5C7F349B0A4CA884B33}
```

（反汇编输出片段：`04b push 0x7 / pop hi 3 0 // cnt=0x7`、`054 dec_mem_ptr / 055 load_to_hi 0 0 / 05e subs_to_hi 0 2 // c-=0x30`、`069 j_flag_neg1 // c<10`、`07b mul_to_hi 1 2 // i<<=4`、`07d add_to_hi 1 0 // i+=c`、`081 push 0x33b488ac / 088 cmp_hi_to_lo 1 2`。）

## 变体与关联

- **同类 CTF 自定义 VM 卡**：[[ctf-reverse-vm-fixed-three-word-highbyte-flag-lowbyte-opcode-dispatch]]（func_table 数组分发 + 定长 3 word 指令 + 条件执行前缀）、[[ctf-reverse-custom-python-vm-bytecode-disassembler]]、[[ctf-reverse-custom-vmc2-vm-isa-extraction-invertible-arx]]、[[ctf-reverse-custom-vm-isa-rol24-xor-base64-inverse]]、[[ctf-reverse-cpp-vector-bytecode-vm-constant-xor]]、[[ctf-reverse-custom-stack-vm-bytecode-constraint-recovery]]（跳转表）。
- **变体**：分派机制可以是 C++ 虚表（本卡）、函数指针表（func_table）、switch 跳转表或 `std::map<string, handler>`；操作数编码常见「一字节拆两个半字节」「定长 word」；自修改字节码有 XOR 常量、异或链表、按 opcode 解密下一段等；比较常量可能按小端逐段存放（本卡），也可能大端。
- **边界**：本卡常量按 hex 字符串反转的等价性依赖「按 32 位小端读入再以字符串打印」；遇到不同端序/不同分段长度时按实际比较指令换算。`xor_block` 解出的字节地址依赖前序长度表，长度表错一位后面全错。

## 检测与防御

- **分析方**：`??_7<类>@@6B@` 虚表里一串“单指令”小函数 + `execute_vm` 里的虚调用循环，是 C++ 虚表 VM 的强指纹；先标结构体命名 vtable，再写带长度表的脚本反汇编是最短路径。
- **出题/防守视角**：虚表分派、hi/lo 半字节编码、`xor_block` 自解密都只是静态噪声，写出解释器即可还原；再加一层常量加密/多层 VM 会显著提高成本。
- **防御（软件保护）**：把校验改成不可静态还原的运算（带状态、非线性）、对字节码/常量再加密、混入无用 handler 与反调试；对分析方而言，优先找出 handler 语义与长度表，再决定是否直接模拟 VM 跑出约束。
