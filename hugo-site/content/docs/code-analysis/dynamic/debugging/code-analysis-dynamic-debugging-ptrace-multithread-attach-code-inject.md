---
id: code-analysis-dynamic-debugging-ptrace-multithread-attach-code-inject
title: ptrace 多线程调试与代码注入要点：逐线程 attach、SIGSTOP 前信号回送、共享断点同步、借 libc 函数在目标栈上执行代码
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: ptrace-multithread-attach-code-injection
tags:
- reverse-engineering
- debugging
- ptrace
- code-injection
- linux
- multithread
cve: []
severity: info
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V899
  verified_at: '2026-11-17T10:08:09+08:00'
  notes: 已对照原文全文核对（原文无图片，img 目录为空）：细节一逐线程 attach 与 /proc/<pid>/task 枚举、细节二 SIGSTOP 前信号 tkill 回送、细节三 /proc/pid/mem 与内核 3.2 process_vm_readv/writev、细节四 int3 断点代码段共享与未 attach 线程触发 SIGTRAP 致进程退出、细节五注入流程与『栈承载参数+返回地址置0+system』最简调用、细节六 x86_64 SP 16 字节对齐 movaps SIGSEGV，全部与卡/原文一致且具体可复用。dedup_review 成立：候选均相似度<0.12，既有 pentest ptrace 卡为攻击链视角（shellcode/SO 注入、远程 mmap、容器逃逸），本卡为调试器工程细节，非同链。卡已诚实标注无完整 PoC（仅伪代码）。原文未标版本，未设 affected_versions；未复跑。
url: /docs/code-analysis/dynamic/debugging/code-analysis-dynamic-debugging-ptrace-multithread-attach-code-inject/
draft: false
kb_aliases:
- ptrace 代码注入
- ptrace 多线程 attach
- ptrace 调试细节
- PTRACE_ATTACH 信号回送
- ptrace 函数调用注入
- process_vm_readv/writev
---

## 一句话结论

Linux 上 ptrace 的操作粒度是线程而非进程：对多线程目标要逐个 attach 才能让整个进程停下；attach 后等待 SIGSTOP 期间若先收到其他信号必须用 `tkill` 原样送回；代码段断点是全进程共享的，新线程也要及时 attach 否则 SIGTRAP 无人捕获导致进程退出；利用 ptrace 改寄存器与内存即可把 PC 指向 libc 函数（如 `system`）并以目标栈承载参数，RET 到 0 触发 SIGSEGV 后恢复上下文，实现无 mmap、无改代码段的代码执行。

## 原理

- **线程粒度**：Linux 中线程即轻量级进程，`/proc/<pid>/task/` 列出全部线程号；`PTRACE_ATTACH` 只停一个线程，其余线程继续运行，因此多线程目标必须对每个 TID 逐一 attach。
- **attach 握手**：被 attach 的线程进入 STOP 并收到 SIGSTOP；在 SIGSTOP 之前还可能投递其他信号（如业务信号），简单循环 `waitpid` 丢弃这些信号会改变目标行为，正确做法是 `tkill(tid, sig)` 回送后再继续等待 SIGSTOP。
- **内存读写**：寄存器/栈/代码段读写要求线程 STOP；`/proc/<pid>/mem` 映射整个进程地址空间，可改代码段、栈、数据段；内核 3.2 起另有 `process_vm_readv`/`process_vm_writev` 作为无文件 IPC 读写手段。
- **断点共享性**：x86 断点原理是把指令首字节替换为 `int3`（0xCC）；寄存器与栈帧线程私有，但代码段全进程共享，任何线程执行到都会触发 SIGTRAP——未 attach 的线程触发时无人处理，进程异常退出，故需跟踪新线程产生并 attach。
- **注入流程**：保存全部寄存器 → 构造参数并改 PC 指向目标函数 → 在返回路径上设置陷阱（TRAP 指令或把返回地址置 0）→ `PTRACE_CONT` → 捕获 SIGTRAP/SIGSEGV → 恢复寄存器上下文。最简形态无需申请可执行内存：把字符串压入目标栈、抬高 SP 保持 x86_64 16 字节对齐、`rdi` 指向栈顶字符串、PC 指向 `system`，RET 到 0 触发 SIGSEGV 后恢复。
- **栈对齐**：x86_64 调用 libc 函数要求 SP 16 字节对齐，否则 `movaps` 类 SSE 指令会 SIGSEGV（汇编与 C 混调场景同样常见）。

## 触发条件

- 具备对目标进程的 ptrace 权限：同用户且未开 Yama `ptrace_scope` 限制，或有 `CAP_SYS_PTRACE`/root。
- 目标为 Linux 进程；需要注入/调试的模块（如 libc 地址）在目标中已加载，或可算出地址。
- 多线程目标需要枚举线程并逐个 attach；注入需要目标线程可被 STOP 并跑完一次函数调用。

## 利用步骤

1. 枚举线程：`ls /proc/<pid>/task/`，对每个 TID 执行 `PTRACE_ATTACH` 并各自 `waitpid(..., __WALL)`。
2. attach 循环中，若 waitpid 返回的信号不是 SIGSTOP，先 `tkill(tid, sig)` 回送再继续等待，避免吞掉目标信号。
3. 读写内存：优先 `process_vm_readv/writev`，或直接用 `/proc/<pid>/mem` 的 pread/pwrite；操作时保证目标线程处于 STOP。
4. 注入函数调用（以 `system("echo 123")` 为例，x86_64）：抬高 SP 8 字节并在栈上写入字符串；修改 `rdi` 指向该字符串；`PC` 设为 libc 中 `system` 地址；在栈上压 0 作为返回地址；`PTRACE_CONT`。
5. `system` 执行完毕 RET 到 0，触发 SIGSEGV，tracer 捕获后恢复原始寄存器上下文并 detach。
6. 若目标为多线程：注入前后维护对所有线程的 attach 状态；下软件断点后跟踪 `clone`/新线程事件，对新线程补 attach。

## PoC

无完整 PoC（原文为技术要点总结，未附可编译代码）。核心注入流程伪代码：

```c
// 1) 保存 regs；2) 栈上写 "echo 123\0"
// 3) rdi = 字符串地址；4) 栈保持 16 字节对齐；5) pc = libc system
// 6) 返回地址压 0；7) PTRACE_CONT
ptrace(PTRACE_SETREGS, tid, 0, &regs);
ptrace(PTRACE_CONT, tid, 0, 0);
waitpid(tid, &status, __WALL);   // system 返回后 RET 到 0 -> SIGSEGV
ptrace(PTRACE_SETREGS, tid, 0, &saved_regs);
ptrace(PTRACE_DETACH, tid, 0, 0);
```

## 变体与关联

- 变体：用 `mmap`/`malloc` 申请可执行内存或修改代码段放置 TRAP 后恢复，替代"返回地址置 0"的陷阱方式。
- 变体：`PTRACE_SINGLESTEP` 单步、`PTRACE_SYSCALL` 系统调用跟踪配合断点实现更复杂的注入/跟踪逻辑。
- 关联：[[code-analysis-dynamic-debugging-hardware-breakpoint-dr6-single-step-source]]（硬件断点判别）；[[code-analysis-dynamic-debugging-memory-breakpoint-virtualprotectex-page-protection]]（内存断点）。

## 检测与防御

- 检测：`PTRACE_ATTACH` 会改变目标/线程的 tracer 关系，可由目标进程用 `prctl(PR_SET_DUMPABLE)`、`/proc/self/status` 的 TracerPid 自查；安全产品监控高频 ptrace attach 与 `/proc/*/mem` 写入。
- 防御：开启 Yama `kernel.yama.ptrace_scope=1/2/3` 限制跨进程 ptrace；容器内用 seccomp 过滤 `ptrace`、`process_vm_writev`；敏感进程专用用户与最小权限运行。
- 加固：对关键进程做完整性度量与运行时可执行内存审计（注入常伴随 RWX 或代码段改写）。
