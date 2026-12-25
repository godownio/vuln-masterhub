---
id: tools-ida-hexrays-new-insn-hlt-feature-bits-hidden-operand
title: Hex-Rays 反编译不支持的新指令（ARMv8.3 PAC）会丢操作数：IDAPython 复用 HLT 的 CF_CHG1|CF_USE2|CF_USE3 特征位并加隐藏第三操作数，保留 __asm 且寄存器使用正确
type: scenario
domain: tools
path: tools/ida
technique: ida-hexrays-custom-insn-hlt-feature-bits-hidden-operand
tags:
- ida
- idapython
- hexrays
- decompiler
- feature-bits
- processor-t
- custom-instruction
- pac
- aarch64
- reverse-engineering
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1424
  verified_at: '2026-12-20T12:49:41+08:00'
  notes: 已对照原文与图 1 核对；HINT CF_USE1、CF_CHG1|CF_USE2|CF_USE3 枚举、HLT 替身与隐藏第三操作数、ev_emu_insn 均与原文一致；IDA 7.2 beta 支持 PAC 系原文预测措辞
url: /docs/tools/ida/tools-ida-hexrays-new-insn-hlt-feature-bits-hidden-operand/
draft: false
kb_aliases:
- Hex-Rays PAC 反编译
- HLT feature bits 复用
- CF_CHG1 CF_USE2 CF_USE3
- idaapi.ph_get_instruc
- 隐藏第三操作数
- Hex-Rays 操作数丢失
- aarch64_pac.py
- HINT 特征位 CF_USE1
- Hex-Rays __asm 粘合
---

## 一句话结论

IDA/Hex-Rays 尚不支持新指令（如 ARMv8.3 的 PAC 系列）时，若把 `PACIA` 等映射到 `HINT` 这类非 PAC 等价物，Hex-Rays 会因 HINT 的 feature bits 只有 `CF_USE1` 而认为该指令只用第一个操作数，于是按此优化掉依赖第二操作数的语句、给出错误的反编译结果；更优雅的 IDAPython 解法是复用 ARM64 `processor_t` 中已存在的一条指令——`HLT`（其特征位是疑似复制粘贴错误的 `CF_CHG1|CF_USE2|CF_USE3`，且 Hex-Rays 不会反编译它）——并给 PAC 指令补一个等于第一个操作数的隐藏第三操作数，从而让 Hex-Rays 保留 `__asm` 块、同时正确识别「两个操作数都被使用、只改第一个」。

## 原理

- **问题来源（PAC 指令的替代表示）**：修改版插件如 xerub 的 PAC 插件把 PAC 指令转成非 PAC 等价指令（`RETAA`→`RET` 等），把真正的指令信息放到 `insn` 的 `insnpref` 字段并在输出时正确显示；这样 Hex-Rays 只看到经典 ARM 指令，能反编译含 `RET`、`BLR`、`BR`、`ERET`、`LDR` 验证版的函数。但 `PACXXX`（如 `PACIA`）没有非 PAC 等价指令，xerub 转而把它们转成 `HINT`（在无 PAC 的 ARMv8 上 HINT 是空操作）。
- **Hex-Rays 为什么出错**：Hex-Rays 不知道如何把 HINT 转成微码，于是放置 `__asm {...}` 块；放 `__asm` 时会通过检测 asm 块使用/修改了什么来粘合 C 代码，并创建类似寄存器名的新变量。判断读取哪些寄存器，Hex-Rays 使用**指令 feature bits**（定义每条指令使用/更改哪些操作数）；这些位特定于 `processor_t` 对象，**不能通过插件编辑**（见 `instruc_t`、feature bits、`processor_t` 文档）。
- **用户自定义指令为何不直接解决**：可以通过 `insn.itype >= CUSTOM_CMD_ITYPE` 把用户定义指令加入处理器，但这类指令的特征位按 `has_insn_feature` 逻辑应为 0；而 HINT 特征位只有 `CF_USE1` → Hex-Rays 认为 `PAC*` 仅使用第一个操作数，按此优化、删除重要语句并做错误假设。
- **反编译结果对比（原文示例）**：期望的是

```c
void sub_XXX()
{
  __asm { PACIBSP }
  _X8 = qword_XXXX;
  _X9 = 0x1234;
  __asm { AUTIZA X8; PACIA X8, X9 }
  qword_YYY = _X8;        // 保存 PAC 之后的 X8
  return 1;
}
```

  实际得到的是（`qword_YYY = _X8` 被优化成 `qword_YYY = qword_XXXX`，第二操作数 X9 的依赖被删）：

```c
void sub_XXX()
{
  __asm { PACIBSP }
  _X8 = qword_XXXX;
  __asm { AUTIZA X8; PACIA X8, X9 }
  qword_YYY = qword_XXXX;
  return 1;
}
```

- **为什么选 HLT**：另两条路——改 ARM 处理器插件去改 HINT 特征位（不够优雅）、写 Hex-Rays Decompiler 插件加 PAC 内联函数（类似 VMX intrinsics 做法，但微码 API 未暴露给 IDAPython，且不想强迫用户编译工具）——都被放弃。转而找 ARM64 `processor_t` 中已有的、满足四项条件的指令：有两个操作数、两者都被使用、只改变第一个、不能被 Hex-Rays 反编译。用 IDAPython 枚举 `ph_get_instruc()`：先查 `CF_CHG1|CF_USE1|CF_USE2` 无匹配（多数 ARM 指令是三操作数）；放宽到 `CF_CHG1|CF_USE2|CF_USE3` 时命中 `HLT`（还有 ERET、HVC 等）。HLT 实际只有一个立即数操作数、没有任何修改操作，却被标成「使用 2、3 并修改 1」，像是复制粘贴错误；而 HLT 不会被 Hex-Rays 反编译，因此成为完美候选。
- **隐藏第三操作数**：把 PAC 指令设置成 HLT 的 itype/特征，再加一个隐藏的第三操作数、令它等于第一个操作数：`CF_CHG1` 表示改第一个（Xd），`CF_USE2` 表示用第二个（Xn），`CF_USE3` 借隐藏副本让第一个（Xd）也被视为「被使用」——正好等价于「两个操作数都用、只改第一个」。
- **效果与代价**：实现为纯 IDAPython 脚本，未明显拖慢分析速度；反汇编文本层面照常显示 PAC 指令，Hex-Rays 对不认识的指令原样放进 `__asm` 块（图 1 可见 `__asm { PACIB X2, X0 }`、`__asm { PACDA X3, X0 }`、`__asm { PACDB X4, X0; PACIA X17, X0 }` 多指令 asm 块），寄存器使用正确。
- **附加**：用 `ev_emu_insn` 回调强制 IDA 把 `BRK` 当作中断指令处理。

## 触发条件

- IDA/Hex-Rays 版本尚未内置支持目标新指令（文中为 IDA 7.2 测试版之前对 PAC 的支持；IDA 7.2 beta 之后官方会支持 PAC）。
- 该指令没有可用的非 PAC 等价表示、Hex-Rays 不会对其生成微码（落到 `__asm` 块），且因特征位缺失导致操作数使用被误判。
- 允许运行 IDAPython 脚本，且能访问 `idaapi.ph_get_instruc()`、`insn_t` 操作数构造（插件需要在反汇编/分析阶段按指令设置 itype 与操作数）。

## 利用步骤

1. 用 `idaapi.ph_get_instruc()` 枚举当前处理器（ARM64）的指令表及其 feature bits，寻找满足目标语义的「替身」：先按 `CF_CHG1|CF_USE1|CF_USE2` 找（原文无匹配），再放宽为 `CF_CHG1|CF_USE2|CF_USE3`（文中命中 HLT/ERET/HVC）。
2. 选一条 Hex-Rays 不会反编译的替身（HLT）：把 PAC 指令的 itype 设为该替身（复用其特征位，而不是注册特征位为 0 的自定义 itype）。
3. 按 PAC 指令语义设置两个真实操作数（如 `PACIA Xd, Xn` 的 Xd、Xn），并添加隐藏第三操作数 = 第一个操作数，使 `CF_USE3` 对应第一个操作数。
4. 反汇编输出时按 PAC 助记符/操作数打印（借 `insnpref` 之类记录原指令），Hex-Rays 侧因替身不被反编译而保留为 `__asm` 块。
5. （可选）注册 `ev_emu_insn` 回调，把 `BRK` 当断点指令处理。
6. 验证：F5 后检查依赖第二操作数的语句是否保留（如 `qword_YYY = _X8` 不再被改成 `qword_YYY = qword_XXXX`），`__asm` 块内指令与寄存器正确。

## PoC

```python
# 原文两段枚举脚本（原为 Python 2 print 语句；IDA 7.4+ 的 IDAPython 请写成 print(...)）
import idaapi

# 先尝试「两操作数都用、只改第一个」
print "\n".join(n for n, v in idaapi.ph_get_instruc()
      if v == idaapi.CF_CHG1 | idaapi.CF_USE1 | idaapi.CF_USE2)
# -> 没有匹配

# 放宽为「改第一个、用第二和第三个」
print "\n".join(n for n, v in idaapi.ph_get_instruc()
      if v == idaapi.CF_CHG1 | idaapi.CF_USE2 | idaapi.CF_USE3)
# -> 命中 HLT（以及 ERET、HVC 等）；选不会被 Hex-Rays 反编译的 HLT 作替身
```

完整插件（把 PAC 指令映射到 HLT itype、补隐藏操作数、`ev_emu_insn` 处理 BRK）见原文给出的 `aarch64_pac.py`；正文未贴全部源码。

## 变体与关联

- 关联：[[tools-ida-hexrays-ctree-initialize-list-head-fold]]（另一 Hex-Rays/IDAPython 插件技巧：ctree visitor 改写伪代码）、[[tools-ida-processor-module-custom-isa-reverse]]（processor_t / 指令语义逆向）、[[binary-pwn-arm64-pac-function-pointer-signing-oracle]]（PAC 指针签名预言机，PAC 攻击背景）、[[mobile-ios-kernelcache-ios12-tagged-pointer-pac-decode]]（同文另一卡：iOS 12 kernelcache 的 PAC/重定位指针解码）。
- 变体：任何「新指令无等价物、Hex-Rays 因 feature bits 误判操作数」的新 ISA 扩展都可用同一思路：挑一条「特征位语义恰好匹配、且 Hex-Rays 不反编译」的既有指令当替身，操作数不足就补隐藏操作数。
- 边界：`HLT` 的特征位是当时 IDA ARM64 processor_t 的产物（原文疑为复制粘贴错误），IDAPython 版本/处理器模块更新后可能变化；IDA 7.2 beta 起官方支持 PAC，此法对已内置支持的指令不再必要；文中插件源码未在正文完整给出，具体 `insn_t` 字段赋值需按实际插件实现。

## 检测与防御

- 这不是攻击技术而是反编译辅助：正确性要点是替身指令的 feature bits 必须与目标指令「使用/修改」语义一致，并确认 Hex-Rays 确实不反编译该替身（否则会生成错误微码）。
- 验证：对典型函数做 F5 前后对比（重点看第二操作数寄存器是否被错误消去）；在样本集上回归，注意脚本不应显著拖慢分析。
- 兼容性：处理器模块升级 / IDA 新版本可能修掉 HLT 的特征位或原生支持 PAC，脚本应检测 `ph_get_instruc()` 结果与 IDA 版本后再选择替身。
