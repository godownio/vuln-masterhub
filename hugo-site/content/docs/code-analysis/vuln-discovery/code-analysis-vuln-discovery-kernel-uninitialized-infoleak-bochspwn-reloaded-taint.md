---
id: code-analysis-vuln-discovery-kernel-uninitialized-infoleak-bochspwn-reloaded-taint
title: 内核未初始化信息泄露漏洞挖掘：五类未初始化/整块拷贝模式 + bochspwn-reloaded（Bochs 插桩 shadow memory 污点追踪）检测设计
type: scenario
domain: code-analysis
path: code-analysis/vuln-discovery
technique: kernel-uninitialized-infoleak-patterns-bochs-shadow-memory-taint-tracking
tags:
- vuln-discovery
- kernel
- infoleak
- uninitialized-memory
- taint-analysis
- bochs
- shadow-memory
- instrumentation
- windows
- linux
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1329
  verified_at: '2026-12-16T18:37:30+08:00'
  notes: 已对照原文全文与20张图片逐张核对：五类未初始化泄漏示例（NtMultiplyByTwo/NtArithOperations/NtSmallSum结构体填充与联合体/NtGetSystemPath/NtMagicValues 魔数0xdeadbeef/0xbadc0ffe/0xcafed00d）、shadow memory 元数据表（Windows 6GB/Linux 3GB）、bx_instr_before/after_execution 伪代码、__chkstk xchg eax,esp、__SEH_prolog4、AllocFreeTmpBuffer、_memcpy cmp ecx,8、x64 memmove 入口、Linux memcpy 宏补丁、__put_user 与 prefetcht1/prefetcht2 插入均与截图一致；原文仅说明32位实现/64位差异未声明受影响版本，未设置 affected_versions；dedup top 为自身，其余为不同场景非重复。
url: /docs/code-analysis/vuln-discovery/code-analysis-vuln-discovery-kernel-uninitialized-infoleak-bochspwn-reloaded-taint/
draft: false
kb_aliases:
- 内核信息泄露漏洞挖掘
- bochspwn-reloaded
- shadow memory 污点追踪
- 未初始化内存泄露检测
- 内核栈污点标记
- ExAllocatePoolWithTag hook 污点
- prefetcht1 hypercall 检测
- kernel infoleak taint analysis
---

## 一句话结论

内核信息泄露主要有两类根因：C 语言层面（未初始化局部变量、未初始化结构体成员/保留字段、结构体对齐填充、联合体只写小成员、固定长度数组/按用户 `OutputLength` 分配后整块 `sizeof` 回拷），以及内核编程模式层面（动态分配内存复用、固定长度缓冲不按实际长度拷贝）；bochspwn-reloaded 在 Bochs 模拟器中做逐字节污点追踪来批量挖这类「内核→用户」泄露：shadow memory 为每字节记 taint 与分配元数据，栈靠监视 ESP 变化打标、堆/池靠 hook `ExAllocatePoolWithTag` 打标，`memcpy`/`rep movs` 处做污点传播，在 `copy_to_user` 及用 `prefetcht1/prefetcht2` 当 hypercall 信号的 `put_user` 处检测未初始化字节被拷回用户态。

## 原理

- **C 语言带来的未初始化泄露模式**（原文用 Windows 系统调用风格示例说明，核心都是 `sizeof` 导致拷贝的数据多于被初始化的数据）：
  1. **未初始化局部变量**：如 `DWORD OutputValue; if (InputValue != 0) OutputValue = InputValue * 2; *OutputPointer = OutputValue;`，输入为 0 时把栈上残留值写回用户态。
  2. **结构体成员/保留字段未初始化**：`struct _SYSCALL_OUTPUT { DWORD Sum; DWORD Product; DWORD Reserved; }` 只给 `Sum`、`Product` 赋值，`RtlCopyMemory(OutputPointer, &OutputStruct, sizeof(SYSCALL_OUTPUT))` 把未初始化的 `Reserved` 一起拷出。
  3. **结构体对齐填充**：`struct { DWORD Sum; QWORD LargeSum; }` 即使 `Sum` 与 `LargeSum` 都被初始化，`Sum` 与 8 字节对齐的 `LargeSum` 之间 4 字节填充（0x4~0x7）仍是旧内存，整结构拷贝即泄露。解决思路：显式声明并初始化填充字节、`__attribute__((packed))` 取消对齐、或序列化到字节缓冲再反序列化（原文认为 packed 在内核实践中较合适）。
  4. **联合体只设置小成员**：`union { DWORD Sum; QWORD LargeSum; }` 只写 `Sum = InputValue + 2` 后按 `sizeof(联合体)`=8 拷贝，高 4 字节未初始化（堆栈残留）。
  5. **固定长度数组/缓冲整块拷贝**：如 `CHAR SystemPath[MAX_PATH]` 经 `RtlGetSystemPath` 成功后仍 `RtlCopyMemory(OutputPath, SystemPath, sizeof(SystemPath))`，忽略字符串实际长度，260 字节里未用到的尾部全部泄露。
- **内核编程模式带来的问题**：动态分配的内存存在重用；以及内核按用户传入的 `OutputLength` 分配缓冲后只填前几个字段却整块回拷——如 `NtMagicValues(OutputPointer, OutputLength)` 在 `OutputLength < 3*sizeof(DWORD)` 时返回 `STATUS_BUFFER_TOO_SMALL`，否则 `KernelBuffer = Allocate(OutputLength)`，仅写入 `KernelBuffer[0..2]` 三个魔数后 `RtlCopyMemory(OutputPointer, KernelBuffer, OutputLength)`，尾部未初始化数据按用户可控长度泄露（并可通过 `OutputLength` 放大泄露量）。
- **bochspwn-reloaded 的 shadow memory 设计**：对 guest 内存每字节映射一份污点元数据；32 位系统除 taint（uint8、1 字节粒度）外还记录分配 size（uint32、8 字节粒度）、base address、tag/flags（Windows 池 tag / Linux 堆 flag）、origin（请求分配的指令地址）；内存占用 Windows/linux 总影子约 6GB/3GB。64 位下不再保存 size/base/tag，只保留 origin，改用 `std::unordered_map<uint64_t,uint64_t> origins` 稀疏存储。Windows 不支持 memory overcommitment，用异常按需提交：`VirtualAlloc(MEM_RESERVE)` 保留 shadow memory 区 + `AddVectoredExceptionHandler` 注册异常处理，访问到未提交影子页触发 `EXCEPTION_ACCESS_VIOLATION` 时在处理器里 `VirtualAlloc(MEM_COMMIT)` 并返回 `EXCEPTION_CONTINUE_EXECUTION`。新分配的堆/池用 `0xaa` 填充、栈用 `0xbb` 填充，既便于调试也能暴露未初始化漏洞。
- **栈污点标记**：`bx_instr_before_execution` 检查指令是否会改 ESP（`SUB/ADD/AND` 且 `i.op[0]==ESP`）记录 `esp_changed` 与旧 `esp_value`；`bx_instr_after_execution` 若发现 `esp_changed && cpu.esp < esp_value`，对 `[cpu.esp, esp_value-1]` 区间 `set_taint(..., origin=cpu.eip)`。32 位 Windows 特例：`__chkstk` 的 `xchg eax, esp` 会更新 ESP，需读 `eax` 值作 origin；`__SEH_prolog4` 建立异常栈帧时需读 `[EBP-8]` 作 origin。
- **池/堆污点标记**：Windows x86 几乎所有内核分配最终走 `ExAllocatePoolWithTag`（stdcall，参数在栈上、返回值在 EAX），hook 该函数即可拿到几乎所有分配信息。x64 用 RCX/RDX/R8 传参且返回时寄存器值可能已被改写，因此需在函数入口/出口各 hook 一次：第一次读 origin 与 size，第二次读 base address 再做污点标记。特殊分配器如 win32k `AllocFreeTmpBuffer` 只分配一次且永不释放、被图形子系统多处复用，需 patch 成每次都调用 `AllocThreadBufferWithTag` 以便正确追踪。
- **污点传播与清除**：内存被非 `memcpy` 指令覆写时清除污点；释放时清除污点（`add esp`、`ExFreePoolWithTag`/`kfree` 等；只对 32 位 Linux/Windows 实现了释放清污点）。内核到内核的数据拷贝做污点传播：
  - Windows x86：`memcpy/memmove/RtlCopyMemory/RtlMoveMemory` 基本基于 `rep movs`，但源码/实现中长度小于 32 字节、非 4 字节对齐、重叠或非 4 字节对齐长度时可能走不同路径而不经过 `rep movsd`；把 `_memcpy` 中 `cmp ecx, 8` 改成 `cmp ecx, 0`（并同样 patch `memmove`）可强制任意长度都走 `rep movsd`。
  - Windows x64：拷贝函数改用 mov/SSE 指令，需在配置文件中用 `memcpy_signature` 匹配 `memmove` 等函数（如入口 `mov r11, rcx; sub rdx, rcx; jb ...; cmp r8, 8`）再调用 `handle_memcpy` 传播；更高版本还会把定长 memcpy 编译成内联 mov 序列。
  - Linux x86：设 `CONFIG_X86_GENERIC=y`、`CONFIG_X86_USE_3DNOW=n` 并 patch 头文件使 `memcpy` 宏在非 KMEMCHECK 下统一走 `__memcpy(memcpy(t,f,n) -> __memcpy((t),(f),(n)))`，保证都经过可插桩的 `rep movsd/movsb` 实现。
- **漏洞检测与 put_user 信号**：在内核→用户拷贝处检查是否存在未初始化（带污点）字节，有则报告。`copy_to_user` 本质是 memcpy，天然在覆盖范围内；但 `put_user` 把字符/整数等简单类型通过寄存器直接写用户态（`__put_user(x, ptr)` 里 `__typeof__(*(ptr)) __x = (x); __pu_err = __put_user_fn(sizeof(*(ptr)), ptr, &__x);`），污点不经过内存拷贝路径。解决办法是修改宏在 `__x = (x)` 前后插入 `__asm("prefetcht1 (%eax)");` 与 `__asm("prefetcht2 (%eax)");`——Bochs 里 `prefetcht1/prefetcht2` 指令被 `BX_CPU_C::NOP` 当 NOP 处理、不影响 guest 执行，可当 hypercall 操作码：插桩检测到 `prefetcht1` 执行时视为「正在读取 `__x`」的信号，若此时 `__x` 含未初始化字节则报告潜在漏洞，`prefetcht2` 关闭该信号。
- **为什么这套方法有效**：未初始化泄露的本质是「内核把一个字节拷贝给用户态，而该字节的来源从未被写过」；shadow memory 把每个字节的「是否由内核写入过」显式建模，再靠指令级插桩在分配、栈变化、拷贝、释放时更新状态，就能不依赖具体函数语义地统一检测；`0xaa`/`0xbb` 填充还能帮助人工确认泄露值。

## 触发条件

- 目标为 x86/x64 的 Windows 或 Linux 内核（需能在 Bochs 模拟器中启动并运行目标系统/驱动；本文重点 32 位实现，含 64 位差异）。
- 内核存在「内核→用户」数据回拷路径（`copy_to_user`/`put_user` 或等价的驱动 IOCTL 输出），且数据源可能包含未初始化内存（栈局部/结构体填充/联合体/池缓冲/按用户长度分配的缓冲）。
- 使用 bochspwn-reloaded 需具备：Bochs 插桩构建、shadow memory 与异常处理机制、针对目标内核版本的函数 hook 与 patch（`ExAllocatePoolWithTag`、`memcpy/memmove`、`__put_user` 等）。
- 64 位场景下定长拷贝可能被内联优化，需配置 `memcpy_signature` 或更多插桩才能覆盖。

## 利用步骤

（此处「利用」= 漏洞挖掘/检测流程）

1. **先做代码模式排查（静态）**：在 syscall/驱动输出路径搜 `sizeof` 整块拷贝、结构体/联合体只初始化部分成员、`RtlCopyMemory/copy_to_user` 长度来自用户参数或固定 `sizeof` 的写法，对照上文 5 类模式与 `OutputLength` 模式快速定位候选接口。
2. **布置 Bochs 污点环境**：给 shadow memory 预留地址空间（Windows 用 `VirtualAlloc(MEM_RESERVE)` + VEH 按需 `MEM_COMMIT`；Linux 可用 overcommit），设置新分配堆/池填 `0xaa`、栈填 `0xbb`。
3. **插桩分配点打污点**：x86 hook `ExAllocatePoolWithTag`（或 Linux 分配函数）记录 origin/size/base 并置 taint；x64 入口+出口两次 hook；对 win32k 等自建分配器（`AllocFreeTmpBuffer`）patch 到可追踪分配函数。
4. **插桩栈变化**：before/after execution 比较 ESP，ESP 变小则对新区间打栈污点；处理 `__chkstk`（读 EAX）与 `__SEH_prolog4`（读 `[EBP-8]`）取 origin。
5. **插桩拷贝与资源生命周期**：hook `memcpy/memmove`（x86 把 `cmp ecx,8` 改 0 强制走 `rep movsd`；Linux patch 头文件走 `__memcpy`；x64 用 `memcpy_signature` 匹配 `memmove` 等）传播污点；释放/覆写时清除污点。
6. **在回拷点检测**：对 `copy_to_user` 等 memcpy 型路径直接检查被拷贝字节的 taint；对 `put_user` 使用改过的宏插入 `prefetcht1`/`prefetcht2` 信号，在插桩里捕获 `prefetcht1` 并检查 `__x` 是否有污点。
7. **定位漏洞点**：命中时通过 origin（分配/栈调整指令的 EIP）回溯泄漏来源与 syscall，再用 0xaa/0xbb 残留值在真实系统上做最小复现。
8. **人工复核**：确认回拷路径确为用户可达、输出缓冲由内核拷贝到用户、且泄露字节未被后续初始化/清零。

## PoC

原文给出的是漏洞模式示例与工具设计伪代码/汇编片段，无单一端到端 PoC。最小复现示例（按原文示例结构整理）：

```c
// 模式 1：未初始化局部变量（InputValue==0 时写回栈残留）
NTSTATUS NtMultiplyByTwo(DWORD InputValue, LPDWORD OutputPointer) {
    DWORD OutputValue;
    if (InputValue != 0) OutputValue = InputValue * 2;
    *OutputPointer = OutputValue;          // 未初始化泄露
    return STATUS_SUCCESS;
}

// 模式 2/3：结构体保留字段或对齐填充未初始化，按 sizeof 整块拷贝
typedef struct { DWORD Sum; DWORD Product; DWORD Reserved; } SYSCALL_OUTPUT;
// 仅赋值 Sum、Product；RtlCopyMemory(OutputPointer, &OutputStruct, sizeof(SYSCALL_OUTPUT));

typedef struct { DWORD Sum; QWORD LargeSum; } SYSCALL_OUTPUT2;
// Sum 与 LargeSum 均赋值，但 0x4~0x7 填充字节未初始化，sizeof=16 整块拷出

// 模式 4：联合体只写小成员
typedef union { DWORD Sum; QWORD LargeSum; } SYSCALL_OUTPUT3;
// OutputUnion.Sum = InputValue + 2; RtlCopyMemory(OutputPointer, &OutputUnion, sizeof(SYSCALL_OUTPUT3));

// 模式 5：固定长度缓冲不按实际长度拷贝
NTSTATUS NtGetSystemPath(PCHAR OutputPath) {
    CHAR SystemPath[MAX_PATH];
    if (NT_SUCCESS(Status = RtlGetSystemPath(SystemPath, sizeof(SystemPath))))
        RtlCopyMemory(OutputPath, SystemPath, sizeof(SystemPath)); // 未用尾部泄露
    return Status;
}

// 模式 6：按用户 OutputLength 分配并整块回拷
NTSTATUS NtMagicValues(LPDWORD OutputPointer, DWORD OutputLength) {
    if (OutputLength < 3 * sizeof(DWORD)) return STATUS_BUFFER_TOO_SMALL;
    LPDWORD KernelBuffer = Allocate(OutputLength);
    KernelBuffer[0] = 0xdeadbeef; KernelBuffer[1] = 0xbadc0ffe; KernelBuffer[2] = 0xcafed00d;
    RtlCopyMemory(OutputPointer, KernelBuffer, OutputLength);      // 尾部未初始化泄露
    Free(KernelBuffer);
    return STATUS_SUCCESS;
}
```

```c
// bochspwn-reloaded 栈污点标记核心逻辑（伪代码）
void bx_instr_before_execution(CPU cpu, instruction i) {
    if (!cpu.protected_mode || !os::is_kernel_address(cpu.eip) || !os::is_kernel_address(cpu.esp)) return;
    if ((i.opcode == SUB || i.opcode == ADD || i.opcode == AND) && i.op[0] == ESP) {
        globals::esp_changed = true;
        globals::esp_value = cpu.esp;
    }
}
void bx_instr_after_execution(CPU cpu, instruction i) {
    if (globals::esp_changed && cpu.esp < globals::esp_value)
        set_taint(/*from=*/cpu.esp, /*to=*/globals::esp_value - 1, /*origin=*/cpu.eip);
    globals::esp_changed = false;
}
```

```c
// put_user 检测信号：在 __x = (x) 前后插入 Bochs 中视为 NOP 的 prefetcht1/prefetcht2
__typeof__(*(ptr)) __x = (x);
__asm("prefetcht1 (%eax)");   // 插桩捕获：开始检查 __x 是否含未初始化字节
__x = (x);
__asm("prefetcht2 (%eax)");   // 关闭信号
```

## 变体与关联

- **同系列前作**：bochspwn 用 Bochs 插桩 + 乱序执行找 double fetch 内核竞态；bochspwn-reloaded 把同一套 shadow memory/插桩思路用于未初始化信息泄露（逐字节 taint、分配追踪、拷贝传播、回拷检测）。
- **同为动态挖掘方法**：angr 符号执行 hook `malloc/free` 检测 double free/UAF 见 [[code-analysis-vuln-discovery-angr-alloc-free-hook-double-free-uaf-detection]]；Timeplayer 记录重放 + 符号化污点分析见 [[code-analysis-dynamic-tracing-timeplayer-symbolic-taint-driver-controlcode]]；Coccinelle 静态模式匹配内核 double fetch 见 [[code-analysis-vuln-discovery-pattern-coccinelle-double-fetch-static-matching]]（静态/动态互补：静态全量但误报且需源码，动态需跑目标与插桩但可直接确认）。
- **信息泄露案例**：内核栈未初始化信息泄露的漏洞实例见 [[binary-pwn-kernel-cve-2020-12352-bleedingtooth-a2mp-info-req-stack-infoleak]]；Web/其它场景未初始化泄露可对照库内 uninitialized leak 相关卡。
- **变体/扩展**：其它未初始化挖掘方法（静态分析、审计 `copy_to_user`/`ProbeForWrite` 上下文、不同内核版本 `memset` 差异比较、两次系统调用输出差异 fuzz `NtQuery*`、无污点插桩打标的 digtool）在系列下一篇展开；现代 Windows（Insider 18980 起）已默认初始化 ring0 标量与指针数组，会降低此类漏洞面。
- **边界**：需要 Bochs 可启动目标内核且插桩覆盖到所有分配/拷贝路径；内核内联拷贝、特殊分配器与寄存器传递（`put_user`）是漏报来源；64 位元数据与内联 memcpy 处理更复杂；命中只是「未初始化字节被拷到用户态」，仍需人工判断是否构成可利用信息泄露。

## 检测与防御

- **检测**（防守方视角）：
  - 代码审计：内核/驱动里 `copy_to_user`/`put_user`/IOCTL 输出路径上的未初始化栈变量、未初始化的结构体保留字段与填充、联合体部分初始化、固定大小缓冲或按用户长度分配后整块回拷；关注 `sizeof` 拷贝长度大于已初始化数据长度的写法。
  - 运行时：内核编译开启 `CONFIG_INIT_STACK_ALL_ZERO`/`CONFIG_INIT_ON_ALLOC_DEFAULT_ON`（Linux）、Windows 新版内核默认初始化栈/池内存；开启 `CONFIG_KMEMCHECK` 等检查工具；对输出缓冲返回前做 memset/零初始化。
- **防御**：
  - 输出结构体字段逐个赋值并显式清零（`RtlZeroMemory`/`memset` 结构体后再填）；对填充字节用 `__attribute__((packed))` 或显式初始化；按实际数据长度拷贝而不是 `sizeof`。
  - 对用户传入的长度参数只用于校验用户缓冲是否足够，不作为内核分配并回拷的依据；返回长度按真实写入长度设置。
  - 启用内核栈/堆自动初始化缓解（Linux `init_on_alloc`/`init_on_free`、Windows 新版内核初始化）、内核地址空间隔离与最小权限；对驱动输出接口做安全评审。
