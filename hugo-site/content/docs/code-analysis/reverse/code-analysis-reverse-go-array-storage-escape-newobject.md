---
id: code-analysis-reverse-go-array-storage-escape-newobject
title: Go 数组对象的三种存储形态识别：栈上直接初始化、静态数据段拷贝与 runtime.newobject 堆分配
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: go-array-storage-escape-newobject
tags:
- go
- golang
- reverse
- array
- escape-analysis
- newobject
- statictmp
- stack
- heap
- ida
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V952
  verified_at: '2026-11-18T04:52:03+08:00'
  notes: 已对照原文与图 03/04/05/06 核对：栈上小数组 mov 初始化、main_statictmp_2 + movups 拷贝、拷贝函数 movups 循环、lea int8_array + runtime.newobject + 字段写回，PoC 指令与截图逐行一致；三种存储形态与逃逸分析解释与原文一致。dedup 无同链重复（与 layout 卡 related 为 string/slice/array 基础布局）。未复现。
url: /docs/code-analysis/reverse/code-analysis-reverse-go-array-storage-escape-newobject/
draft: false
kb_aliases:
- Go 数组存储位置
- Go 逃逸分析
- runtime.newobject 识别
- main_statictmp
- Go 静态数组拷贝
---

## 一句话结论

同一段 Go 数组字面量，在汇编里可能呈现三种形态：小数组直接在栈上逐元素 `mov` 初始化；大数组把初始值放在数据段（`main_statictmp_N`），运行时用 `movups`/拷贝函数搬到栈上；数组地址一旦逃逸（被返回或跨函数存活），编译器改用 `runtime.newobject(类型指针)` 在堆上分配，再初始化字段。识别这三种形态可以快速判断变量是局部数组、静态数据还是堆对象，避免把数据拷贝误认为业务逻辑。

## 原理

- **栈上直接初始化**：数组元素少、地址不逃逸时，编译器在栈帧内分配空间并逐元素写立即数。例如 `a := [...]int{1,2,3}` 会生成一串 `mov [rsp+0C8h+var_76], 201h`、`mov [rsp+0C8h+var_74], 3` 之类的指令。
- **数据段 + 拷贝**：数组较大时，初始值被放进只读数据段（符号常为 `main_statictmp_N`），运行时用 SSE `movups` 从 `cs:main_statictmp_N` 拷贝到栈上；更大或含指针的拷贝可能调用 `runtime.duffcopy`/`typedmemmove` 等函数。逆向时看到 `cs:main_statictmp_*` 和连续 `movups` 就能确认"这是数组/结构体的静态初始值拷贝"，不是外部输入。
- **堆分配（逃逸）**：若数组/对象的地址会返回给调用者或跨函数存活（指针逃逸），Go 的逃逸分析会在编译期把它改为堆分配。汇编上先 `lea rax, 类型`（或 `RTYPE_*`）压入类型指针，再 `call runtime.newobject`；返回的 `rax` 是新对象指针，随后对 `[rax+offset]` 或临时槽写入字段。`newobject` 的参数是类型指针，返回值是新分配对象的地址。
- **为什么成立**：Go 是内存安全的语言，不允许返回指向已销毁栈帧的指针；编译器通过逃逸分析决定对象放栈还是堆。因此"同一个值在不同使用方式下汇编不同"是编译期决策的结果，而不是运行时分支；逆向时按初始化形态即可反推变量的生命周期与作用域。
- **与其他运行时调用的关系**：`make([]T,len,cap)` 走 `runtime.makeslice`（返回 slice 头，数据在堆上）；`new(T)` 走 `runtime.newobject`；`make(map)` 走 `makemap`。三者都是"动态创建"但数据结构不同。

## 触发条件

- 目标是 Go 编译的二进制，反汇编中需要区分局部数组、静态数据与堆对象。
- 看到连续的 `mov`/`movups` 初始化、`main_statictmp_*` 引用或 `runtime.newobject` 调用。
- 需要判断某块内存是否逃逸、是否会被返回，以便还原业务逻辑或漏洞点。

## 利用步骤

1. 在函数内定位数组初始化的指令块：逐元素 `mov` → 栈上小数组；`cs:main_statictmp_N` + `movups` → 数据段静态初始值拷贝到栈。
2. 若看到 `lea rax, <类型/RTYPE_*>` 后紧跟 `call runtime.newobject`，说明对象逃逸到堆；把返回的指针命名为堆对象，并按字段偏移继续初始化分析。
3. 对 `runtime.makeslice`，按 `{ptr,len,cap}` 三字组还原切片；对 `makemap`/`mapassign` 按 map 类型与键值还原。
4. 判断拷贝函数：`runtime.duffcopy`/`typedmemmove` 等大段拷贝通常是结构体/数组赋值，不必逐字节分析。
5. 结合源码级逃逸分析结论（返回指针、被闭包捕获、存入全局/堆结构）确认对象寿命。

## PoC

```text
; 形态一：栈上小数组逐元素初始化
mov     [rsp+0C8h+var_76], 201h
mov     [rsp+0C8h+var_74], 3

; 形态二：数据段初始值 -> 栈（movups 拷贝）
movups  xmm0, cs:main_statictmp_2
movups  [rsp+0C8h+var_62], xmm0
movups  xmm0, cs:main_statictmp_2
movups  [rsp+0C8h+var_62+9], xmm0

; 形态三：地址逃逸 -> 堆分配
lea     rax, int8_array
mov     [rsp+0C8h+var_C8], rax
call    runtime_newobject
mov     rax, [rsp+0C8h+var_C0]   ; 新对象指针
movzx   ecx, cs:byte_4DDBFA
movzx   edx, cs:main_statictmp_3
```

```text
; 相关动态创建函数
runtime_makeslice(et, len, cap) -> slice {ptr,len,cap}
runtime_newobject(type)         -> 新对象指针
runtime_makemap/makemap_small   -> map 头
```

## 变体与关联

- 变体：含指针的大对象拷贝会调用 `runtime.typedmemmove`/写屏障，而不是纯 `movups`；仍需按其"赋值"语义理解。
- 变体：切片底层数组、字符串数据也可能来自静态数据段或堆，需与 `StringHeader`/`SliceHeader` 三字结构结合判断。
- 变体：Go 1.17+ 寄存器传参与内联会改变初始化指令形态，但"栈/数据段/堆"三种存储决策不变。
- 关联：[[code-analysis-reverse-go-binary-layout-symbol-recovery]]——string/slice/array 头布局、makeslice 与调用约定（本卡补充存储位置与逃逸识别）。
- 关联：[[code-analysis-reverse-go-rtype-struct-itab-method-table]]——`runtime.newobject` 的参数类型指针可用于反查 rtype 与字段布局。
- 关联：[[code-analysis-reverse-go-variadic-closure-reflect-cgo-disassembly]]——闭包捕获也会导致变量逃逸到堆。
- 边界：强内联/LTO 可能把初始化与使用合并；编译器版本差异会改变 `statictmp` 命名与拷贝方式，以实际数据流为准。

## 检测与防御

- 检测（逆向方视角）：先看初始化形态判断存储位置，再结合 `newobject`/`makeslice`/`makemap` 确认动态分配；不要把所有 `movups` 都当业务逻辑。
- 防御（开发方视角）：发布时去符号/混淆可提高分析成本，但逃逸分析与对象布局仍会暴露；敏感数据不要以数组字面量形式硬编码在二进制中。
- 注意：这些是编译器优化/逃逸分析的结果，改变使用方式（返回指针、闭包捕获）就会改变汇编形态，分析时以实际代码为准。
