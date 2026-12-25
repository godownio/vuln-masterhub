---
id: code-analysis-reverse-vm-stack-dispatcher-reverse-workflow
title: 栈式 VM 保护代码逆向流程：由 VStartVM/VMDispatcher 定位 bytecode，动态调试同步 VM stack 逐 opcode 记录伪代码并写 interpreter
type: scenario
domain: code-analysis
path: code-analysis/reverse/vm
technique: stack-vm-dispatcher-bytecode-reverse
tags:
- reverse
- vm
- bytecode
- opcode
- stack-vm
- interpreter
- dynamic-debugging
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1370
  verified_at: '2026-12-18T17:33:23+08:00'
  notes: 已对照原文及 7 张图核对：VStartVM/VMDispatcher 结构、vm_exec((int *)&loop2,156,0,2,0)、loop2 dd 字节码、while(_opcode != 16 && _ip < v36) switch 反编译、case 9u 的 _stack[_sp]=_code[v23]、uint _stack[1002] 位于 [rsp+50h]、x64dbg Synchronize with 菜单均一致；opcode 语义映射与 bytecode 表逐项核对无误；卡内「d0 = r0 = 3」已按原文表改为「d0 = r1 = 3」；未设 affected_versions 正确；dedup 候选均为具体 VM 题 related、非同链
url: /docs/code-analysis/reverse/vm/code-analysis-reverse-vm-stack-dispatcher-reverse-workflow/
draft: false
kb_aliases:
- VM 题分析套路
- 栈式虚拟机逆向
- VStartVM VMDispatcher
- VM bytecode 还原
- VM stack 同步调试
- opcode handler 映射
- 自定义 VM 逆向流程
---

## 一句话结论

对栈式 VM 保护的程序，通用套路是：先在 VM 入口函数（`VStartVM`/`vm_exec`）的参数里找到 bytecode 指针与长度，动态调试时只盯 VM 自己的 `_sp`/`_stack`（位于宿主栈帧固定偏移，如 `rsp+0x50`），沿着 switch 分发器逐个 opcode 记录“opcode→伪代码”，再按需写一个针对性的 interpreter 把 bytecode 翻成高级语言，最后逆算法写解密脚本。

## 原理

- **VM 结构**：`VStartVM`（保存真实寄存器、设 VM 的 `ip`/`sp`/`fp`、给 `stack` 分配空间）→ `VMDispatcher` 循环（读 `_opcode = _code[_ip]`，`switch` 到对应 Handler；Handler 执行完回到分发器，循环条件形如 `_opcode != 16 && _ip < v36`）→ 各 Handler。
- **指令格式**：简单 VM 一条指令为 `操作符 + 操作数`（如 2 字节 `opcode, operand`）；但 bytecode 常按 `int` 数组（`dd`）存放，所以 IDA 数据窗口看到的是 4 字节一项（如 `09 00 00 00 / 03 00 00 00` 即 opcode 9 + 操作数 3），不能按字节硬切。
- **入口参数泄露信息**：`main` 调用 `vm_exec((int *)&loop2, 156, 0, 2, 0)` 直接暴露 bytecode 起始地址 `loop2`、长度、起始 `ip`、全局变量个数、trace 开关；`loop2` 在数据段即可读出一整段 bytecode。
- **VM 栈**：VM 用独立的 `_stack`（声明如 `uint _stack[1002]; // [rsp+50h]`），`_sp` 指向栈顶；栈大小预设（如 1000）保证宿主栈不会覆盖 VM 栈。IDA 反编译中出现 `_stack[++_sp] = _code[v23]` 这类模式即常量压栈类 Handler（ICONST）。
- **为什么看 VM stack 而不是宿主栈**：Handler 之间的中间结果只在 VM 栈上；每次运算把结果压回栈顶，下一条再从栈顶取操作数。把调试器的 Stack 视图同步到 VM 栈位置，就能直接读出每一步 `r0/r1` 与全局变量变化。
- **动态跟踪 + interpreter**：各系统字节码不通用，第一步必须从 handler 反推 opcode 语义；bytecode 较大时再按已还原的 opcode 表写针对性 interpreter（本例：0x09=ICONST、0x0D=GSTORE、0x0B=GLOAD、0x04=ILT、0x08=BRF、0x06=BR、0x0E=PRINT、0x10=HALT、0x01=IADD），把 bytecode 翻成伪汇编/高级语言，进而写解密脚本。

## 触发条件

- 程序把核心逻辑编译成自研栈式 VM 字节码，由 `VStartVM`（或等价入口，参数含 bytecode 指针/长度）与 dispatcher `switch` 解释执行。
- 能在调试器里运行样本并观察 VM 栈（x64dbg/OllyDbg/IDA 远程调试均可）。
- 有伪代码或符号可辅助识别 `_code/_ip/_sp/_stack/_fp` 等变量（IDA 反编译常见 `_opcode`、`_ip`、`_sp` 命名）。

## 利用步骤

1. 找 VM 入口：在 `main`/入口附近寻找参数形如 `(bytecode 指针, 长度, startip, nglobals, trace)` 的调用，参数本身即可定位 bytecode 数组（如 `vm_exec((int *)&loop2, 156, 0, 2, 0)`）。
2. 从数据窗口按 `int` 读取 bytecode（如 `loop2` 的 `dd` 列表），记下地址与长度。
3. 进 dispatcher 循环（如 `while (_opcode != 16 && _ip < v36)`），在 `switch` 读 `_opcode` 处下断，确认 `_sp/_stack` 位置。
4. 调试器 Stack 视图里把栈显示同步到 VM 栈（x64dbg：Stack view → Synchronize with → RSP；本例 `uint _stack[1002]` 位于 `[rsp+50h]`），这样每一步可直接看到 `_stack[_sp]` 的变化。
5. 逐个 opcode 记录：地址、opcode+操作数、伪代码、对应高级语言语句（例如 0x09 0x03 → `r0 = 3`；0x0D 0x00 → `d0 = r1 = 3`；0x0B/0x01/0x04/0x08/0x06/0x0E/0x10 组成 `while(i<N){i++;sum+=i}` 后打印）。
6. 逆完整个 bytecode：先按 opcode 表翻成伪汇编，再整理成 C/Python；bytecode 大时写针对性 interpreter 自动翻译（按 opcode 表打印对应语义并推进 index）。
7. 按还原出的高级语言逻辑写解密/求解脚本（样例只是求和循环，实际题多为校验算法）。

## PoC

入口调用（IDA 伪代码）：

```c
int __cdecl main(int argc, const char **argv, const char **envp)
{
  vm_exec((int *)&loop2, 156, 0, 2, 0LL);
  return 0;
}
```

bytecode 为 int 数组时的数据窗口（节选，每项 4 字节）：

```
loop2   dd 9      ; 0x09  ICONST
        dd 3      ;         3
        dd 0Dh    ; 0x0D  GSTORE
        dd 0      ;         d0
        dd 9
        dd 0
        ...
        dd 0Eh    ; 0x0E  PRINT
        dd 10h    ; 0x10  HALT
```

逐 opcode 记录的中间表（节选）：

```
0x09,0x03   r0 = 3              0     // init
0x0D,0x00   d0 = r1 = 3         2     // i = 0
0x09,0x00   r0 = 0              4     // N = 3
0x0D,0x01   d1 = r0 = 0         6     // sum = 0
0x0B,0x01   r0 = d1 = 0         12    while(i<N)
0x0B,0x00   r1 = d0 = 3         14
0x04        ILT                 16
0x08,0x23   jmp 35              17
...
0x06,0x0C   jmp 12              33
0x0B,0x02   r0 = d2             35    print sum
0x0E        PRINT               37
0x10        HALT                38
```

针对性的 interpreter 骨架（原文 Python 2，可改 Python 3）：

```python
inst = {0:"noop",1:"iadd",2:"isub",3:"imul",4:"ilt",5:"ieq",6:"br",7:"brt",
        8:"brf",9:"iconst",10:"load",11:"gload",12:"store",13:"gstore",
        14:"print",15:"pop",16:"halt"}
# 逐 opcode 按 inst 表打印语义并推进 index（有操作数的 op 再跳过 1 个操作数）
```

x64dbg 同步栈视图：Stack view → Synchronize with → RSP（本例 VM 栈在 `[rsp+50h]`）。

## 变体与关联

- 同类字节码/opcode 还原技巧：[[ctf-reverse-vm-opcode-low2-format-high6-dispatch]]、[[ctf-reverse-custom-stack-vm-bytecode-constraint-recovery]]、[[ctf-reverse-custom-vm-isa-rol24-xor-base64-inverse]]。
- 工具化还原：Binary Ninja 自定义架构插件 [[code-analysis-reverse-vm-binary-ninja-custom-isa-architecture-plugin]]、Ghidra SLEIGH [[code-analysis-reverse-vm-ghidra-sleigh-processor-pcode-lift]]。
- 真实保护器：[[code-analysis-reverse-vm-vmprotect-identification-behavior-analysis]]。
- 变体：按 opcode 语义直接写 interpreter 批量翻译；或把还原的校验逻辑交给 z3/符号执行。
- 边界：真实保护器（VMProtect/Themida）的 VM 指令常加密/扁平化，不能直接套用明文 switch 分发器的简单流程。

## 检测与防御

- 分析侧：优先动态调试 + VM 栈视图，不硬啃静态 dispatcher；写 interpreter 前必须先弄清每条 handler 的语义。
- 保护侧（防逆向）：对 opcode 做掩码或变长编码、handler 扁平化、bytecode 运行时解密、把 VM 栈藏进分配的堆内存等，可显著抬高本文这种明文分发的逆向成本。
