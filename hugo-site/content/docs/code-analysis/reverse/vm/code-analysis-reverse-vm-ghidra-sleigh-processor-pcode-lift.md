---
id: code-analysis-reverse-vm-ghidra-sleigh-processor-pcode-lift
title: 自定义 VM 字节码逆向：在 Ghidra Processor 中用 SLEIGH 为指令补 P-code 语义（pcodeop/contextreg/export），让反编译器生成可读伪 C
type: scenario
domain: code-analysis
path: code-analysis/reverse/vm
technique: ghidra-sleigh-processor-pcode-semantics-lift
tags:
- reverse-engineering
- ghidra
- sleigh
- p-code
- processor-module
- custom-isa
- vm
- decompiler
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V872
  verified_at: '2026-11-16T19:45:58+08:00'
  notes: 已对照原文与图01-05核对：pcodeop(bss_/stack_/syscall)、contextreg addrmode=(0,2)/switchmode=(3,6) 与 dl 写入 switchmode、oprand export 复用、imm/rel/addr export 与 :8 宽度标注（SleighCompile Could not resolve variable size）、call 压 inst_next/ret 弹 pc/cmp 仅 ZF(offset=0x300)/je·jne/jmp、halt 写成 goto inst_start 死循环等定义与原文逐段一致；图01-05 的伪代码随语义补全逐步出现 bss 访问、syscall、循环与 QWQ（0x51/0x57）等常量比较，与正文相符。原文未涉及版本信息，无 affected_versions 正确。dedup 仅命中自身，Binary Ninja custom ISA 卡为不同工具链 related 非同链；dup-scan 无涉及 pair（substring 命中的 pickle 卡无关）。分析类教程卡，不涉及未打通链。PoC 片段为原文节选，未在 Ghidra 中复跑。
url: /docs/code-analysis/reverse/vm/code-analysis-reverse-vm-ghidra-sleigh-processor-pcode-lift/
draft: false
kb_aliases:
- Ghidra Processor 创建
- SLEIGH P-code
- pcodeop 自定义操作
- contextreg 操作数解析
- 自定义 VM 反编译
- 从汇编到伪代码
---

## 一句话结论

对自定义指令集/VM，在已有 Ghidra Processor 反汇编定义（token、操作码、寄存器）的基础上，为每条指令在 `.sinc`/`.slaspec` 中补写 P-code 语义——用 `pcodeop` 表示 bss/stack/syscall 等外部操作、用 `contextreg`（addrmode/switchmode）驱动操作数解析、用 `export` 暴露立即数/相对地址——Ghidra 反编译器就能把 VM 字节码还原成带分支、循环与变量名的伪 C，直接读出输入校验等核心逻辑。

## 原理

- **P-code 是 Ghidra 的中间表示**：Ghidra 把每条指令翻译为 P-code（寄存器传输语言）序列，反编译器再基于 P-code 做数据流/控制流分析与伪 C 生成。因此指令的 P-code 语义写得越完整，伪代码越接近源码；这是「自定义处理器从汇编到伪代码」的核心工作。
- **自定义外部操作**：VM 的数据段/栈/系统调用并非真实 CPU 语义，可用 `define pcodeop bss_;`、`define pcodeop stack_;`、`define pcodeop syscall;` 声明为黑盒操作，在指令语义里 `local bss_addr:8 = bss_(imm64); rn = *bss_addr;`，反编译结果中会显示为函数式调用/指针解引用。
- **操作数解析与 contextreg**：同一助记符的操作数形态由 `inst_switch`/`data_length` 等字段区分。直接在操作数里引用 `inst_switch` 无法超过当前 token 访问，因此定义 `define context contextreg addrmode=(0,2) switchmode=(3,6);`，在 `dl`（数据长度）规则中把 `inst_switch` 写入 `switchmode`，再用 `oprand: rm is rm & switchmode=0 {export rm;}`、`oprand: imm is imm & switchmode=5 {export imm;}` 复用同一条指令定义。这样 add/dec/mul/div/xor/… 只需写一行语义。
- **export 与大小标注**：立即数（imm8/16/32/64）、相对地址（rel = inst_next + simm/imm）、bss 绝对地址（addr）都用 `export *[const]:8 ...`、`export *[ram]:8 reloc;` 导出，供上层规则直接引用；编译报 `Could not resolve at least 1 variable size` 时，给变量显式标注 `:8` 等宽度即可（如 `local bss_addr:8 = bss_(*[const]:8 imm64:8);`）。
- **控制流语义要完整**：`call [rn]`/`call [rel]` 需先把 `inst_next` 压栈再调用；`ret` 从栈取回 `pc` 后 `return [pc];`；`cmp` 只需实现被用到的 `ZF` 标志（新增 `define register offset=0x300 size=1 [ZF];`）；`je/jne` 用 `if(ZF==1) goto addr;`。分支未定义时反编译器会认为后继不可达而把大量 P-code 优化掉。
- **halt 技巧**：程序结束/halt 指令若直接空语义，反编译器会删除后续不可达代码；参考 x86 实现写成 `:halt is op=0; ... {goto inst_start;}`（跳回自身形成死循环），既表达「不返回」又保留全部代码，伪 C 中会出现 `while(true)` 并保留前后分支判断。
- **收益**：文章对一道 VM 题目完成 mov（bss/stack/imm/寄存器）、算术、push/pop、call/ret、cmp/je/jne/jmp、syscall 的 P-code 定义后，反编译窗口恢复了循环结构与对 `QWQ` 前缀、`G00DR3VR` 等字符串比较的判断逻辑，等效于直接阅读 VM 程序源码。

## 触发条件

- 目标为自定义 ISA/VM 字节码，且已有（或可先写）Ghidra processor 的 token/指令识别定义（本篇承接「从二进制到汇编代码」的前置工作）。
- 有处理器/VM 指令手册或可通过宿主程序逆出指令编码与语义。
- 使用 Ghidra 及 SleighCompile 迭代编译 `.sinc`/`.slaspec`，能反复加载二进制验证反编译结果。
- 分析目标未被强反调试/壳阻断（本篇为静态字节码分析）。

## 利用步骤

1. 先在 Ghidra processor 中定义 token、操作码字段与寄存器（`define token`、`attach variables`），保证二进制能被正确反汇编成指令。
2. 按指令类别补语义：寄存器 mov 直接 `rn = rm;`；bss/stack 访问用 `define pcodeop` + `local addr:8 = ...; rn = *addr;`。
3. 为操作数形态定义 contextreg，把 `inst_switch` 等字段写入 `switchmode`/`addrmode`，再用带条件的 `oprand` 规则复用指令定义，减少重复。
4. 定义 imm/rel/addr 等 symbol 的 `export`，编译报变量大小无法解析时补充 `:8` 等宽度标注。
5. 实现控制流：call 压栈 `inst_next`、ret 弹栈 `return [pc]`、cmp 写 ZF、je/jne 条件 `goto`；最后把 halt 定义为 `goto inst_start;` 死循环。
6. 在 Ghidra 中重新导入/刷新并打开 Decompiler 窗口，检查伪 C 是否出现循环、条件判断与变量；缺语义的指令会被优化掉，逐步补齐直到逻辑可读。
7. 依据伪 C 恢复校验算法/协议，或回到汇编层确认常量与比较顺序。

## PoC

最小语义骨架（SLEIGH 片段，取自文章示例）：

```text
define pcodeop bss_;
define pcodeop stack_;
define pcodeop syscall;

define context contextreg
    addrmode = (0,2)
    switchmode = (3,6)
;

dl: "qword" is data_length>=4 & inst_switch [addrmode=4; switchmode=inst_switch;] {}

imm: imm64 is addrmode=4 ; imm64 {export *[const]:8 imm64;}
oprand: rm is rm & switchmode = 0 {export rm;}
oprand: imm is imm & switchmode = 5 {export imm;}

:mov dl rn, "bss"[imm64] is op=1; dl & inst_switch=1 ; rn; imm64
    { local bss_addr:8 = bss_(*[const]:8 imm64:8); rn = *bss_addr; }
:add dl rn, oprand is op=2; dl & inst_switch; rn ; oprand { rn = rn + oprand; }
:cmp dl rn, rm is op=0x12; dl & inst_switch=0; rn; rm { ZF = rn == rm; }
:je addr is op=0x14; addr { if(ZF==1) goto addr; }
:call rn is op=0x10; inst_switch=6; rn
    { sp = sp - 8; local stack_addr:8 = stack_(sp); *:8 stack_addr = inst_next; call [rn]; }
:halt is op=0; inst_switch & data_length { goto inst_start; }
```

效果：Decompiler 中可见 `if (*plVar1 != 0x57)`、`while (true)` 等结构以及对输入前缀的常量比较。

## 变体与关联

- 同类场景的另一工具链：[[code-analysis-reverse-vm-binary-ninja-custom-isa-architecture-plugin]]（Binary Ninja 加载器 + Architecture 三回调 / LLIL），与本卡 Ghidra SLEIGH 路线互为替代。
- 若只需读校验逻辑，可先停留在汇编层（前篇工作）或用 Unicorn/angr 模拟执行提取结果；补 P-code 伪代码适合逻辑复杂、分支多的 VM。
- 其它 VM/混淆逆向参考：[[code-analysis-reverse-vm-custom-ir-struct-offset-loop-lift]]、[[code-analysis-reverse-obfuscation-silverfox-vm-call-idapython-restore]]。
- 变体：完整实现全部 jxx 标志（CF/SF/OF）可让反编译更准确；syscall 也可建模为带参数的 pcodeop 或自定义调用约定。

## 检测与防御

- 这是分析侧技术；对防御方的含义是：仅靠自定义 VM/字节码混淆无法有效阻止逆向，Ghidra SLEIGH 等框架可低成本恢复伪代码。
- 提高分析成本需要叠加反调试、字节码加密/运行时自解密、指令语义随上下文变化等手段，并避免在字节码中留下明文字符串比较特征（文章正是靠常量比较直接读出校验逻辑）。
- 对恶意样本分析场景，可将完整 SLEIGH 定义入库复用（同一 VM 家族的样本只需一次建模）。
