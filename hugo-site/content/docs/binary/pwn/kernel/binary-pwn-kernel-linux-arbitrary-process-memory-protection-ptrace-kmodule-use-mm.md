---
id: binary-pwn-kernel-linux-arbitrary-process-memory-protection-ptrace-kmodule-use-mm
title: Linux root/内核态修改任意进程内存保护的三条路线：ptrace 注入 mprotect 系统调用、内核模块改 vma 调 change_protection、工作队列 use_mm + do_mprotect_pkey 绕过目标 seccomp 禁 mprotect
type: scenario
domain: binary
path: binary/pwn/kernel
technique: linux-arbitrary-process-mprotect-ptrace-kmodule-use-mm-do-mprotect-pkey
tags:
- linux
- kernel
- kernel-module
- ptrace
- mprotect
- seccomp
- memory-protection
- root
- binary
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1391
  verified_at: '2026-12-19T18:40:10+08:00'
  notes: 已对照原文（译文）核对：mprotect/pkey_mprotect 仅作用于当前进程、方法一 ptrace 在可执行区写 0f 05 设 rax=10/rdi/rsi/rdx/rip 且 seccomp 下失效、方法二 find_get_pid→get_pid_task→get_task_mm→find_vma 改 vm_flags 调 vma_set_page_prot_func/change_protection_func（需 kallsyms）、方法三 workqueue 中 use_mm+do_mprotect_pkey(start,len,prot,-1)+unuse_mm 绕过 seccomp 均与原文一致；原文假设 root 且无内联完整 PoC（仅给片段、源码在外部仓库），卡中已如实注明未执行。dedup 仅 related 无重复。
url: /docs/binary/pwn/kernel/binary-pwn-kernel-linux-arbitrary-process-memory-protection-ptrace-kmodule-use-mm/
draft: false
kb_aliases:
- 修改任意进程内存保护
- 任意进程 mprotect
- suprotect
- use_mm do_mprotect_pkey
- ptrace 注入 mprotect
- 内核模块改页保护
- seccomp 进程改内存保护
---

## 一句话结论

Linux 的 `mprotect`/`pkey_mprotect` 只作用于当前进程的地址空间；当以 root 需要修改任意进程（尤其是启用 seccomp、自身调用 mprotect 会被杀的进程）的内存页保护标志时，有三种“让目标/内核代为执行”的路线：① ptrace 把 `syscall` 指令注入目标并设寄存器调 mprotect（目标有 seccomp 时失效）；② 内核模块取目标 mm 的 `vm_area_struct` 改 `vm_flags` 再调 `vma_set_page_prot`/`change_protection`；③ 内核工作队列里用 `use_mm(target_mm)` 切到目标地址空间后调用内核内部函数 `do_mprotect_pkey`（最通用，绕过 seccomp 且不碰 vma 内部细节，原文 PoC 即此法）。

## 原理

- 每个进程有独立虚拟地址空间，页有读/写/执行保护标志，由页表决定（x64 下不存在“只写”页，申请独占写页也总是可读）。
- Windows 有 `VirtualProtectEx(hProcess)` 可直接改他进程；Linux 只有 `mprotect`/`pkey_mprotect`，没有目标进程参数，只能改 `current` 的 mm；`seccomp` 会阻止/杀死调用被禁系统调用（如 mprotect）的目标进程，所以必须从别的执行上下文下手（原文假设 root 权限）。
- **方法一 ptrace 注入**：ptrace 可读写目标内存与寄存器。停住目标（多线程要停其他线程）→ 由 `/proc/PID/maps` 找可执行区写入 `syscall` 指令（`0f 05`）→ 按 System V 调用约定设 `rax=10`（mprotect 系统调用号）、`rdi=start`、`rsi=len`、`rdx=prot`，`rip` 指向注入点 → ptrace 跟踪系统调用进入/退出 → 恢复被覆盖字节与寄存器并 detach。缺点：目标启用 seccomp 后 mprotect 仍被内核拒绝，进程被杀。
- **方法二内核模块模拟**：`find_get_pid` → `get_pid_task(PIDTYPE_PID)` → `get_task_mm(task)` 取得目标 mm；`find_vma(mm, addr)` 找 `vm_area_struct`；改 `vm_flags`（体系结构无关标志）、调 `vma_set_page_prot_func` 依据 vm_flags 更新 `vm_page_prot`、调 `change_protection_func` 真正更新页表。坑：只实现了 mprotect 最基本部分（缺内存区域分割/合并），且这两个函数未被内核导出，需经 `/proc/kallsyms` 取址，内部实现易变。
- **方法三 workqueue + use_mm（原文最终方案）**：在自己的内核线程（workqueue）里执行工作例程，先 `use_mm(target_mm)` 把当前（内核）线程的地址空间切到目标进程，再调用 `do_mprotect_pkey(start, len, prot, -1)`——这是内核实现 mprotect/pkey_mprotect 系统调用的内部函数，只用 kallsyms 取它的地址，不触碰 vma 结构细节；最后 `unuse_mm(mm)`。seccomp 只约束用户态线程，内核线程不受其限制，因此能改被 seccomp 禁 mprotect 的进程。
- 原文指出 `use_mm` 文档明确“仅用于从内核线程上下文调用”，所以用工作队列这种内核线程来跑代码。

## 触发条件

- 具备 root（可加载内核模块 / 可 ptrace 目标进程）；原文明确假设 root。
- Linux x86_64（示例），目标进程可能是 seccomp 沙箱进程，需要改其某段内存的保护（如 R→RW 或 R→RX）。
- 方法二/三需内核带 kallsyms 支持（原文称需能解析未导出函数地址）；`do_mprotect_pkey` 等内部符号需在目标内核中存在（版本相关）。
- 方法一仅在目标未启用 seccomp 或 seccomp 放行 mprotect 时可用。

## 利用步骤

1. 取得目标 PID 与要改的地址区间/目标保护标志（`/proc/PID/maps` 查看映射）。
2. 选择代执行方式：
   - 方法一：`PTRACE_ATTACH`（多线程停其余线程）→ 在可执行区写 `0f 05` → 设 `rax=10, rdi, rsi, rdx` 并改 `rip` → 跟踪 syscall 进入/退出 → 恢复内存与寄存器 → detach。
   - 方法二：内核模块加载后按 `find_get_pid → get_pid_task → get_task_mm → find_vma` 取 vma；改 `vm_flags` → `vma_set_page_prot_func` → `change_protection_func`（后两者经 kallsyms 取址）。
   - 方法三：内核模块通过 IOCTL 接收请求，取 `get_task_mm(task)` 得到 mm，向工作队列调度例程执行 `use_mm` + `do_mprotect_pkey` + `unuse_mm`。
3. 验证：读 `/proc/PID/maps` 对应区域的权限位是否变化，或在目标进程内执行依赖新权限的访问。
4. 原文最终 PoC 为 suprotect 内核模块（方法三，源码链接在其文中）。

## PoC

原文未内联完整可执行 PoC，只给出方法三的工作例程与方法二取 mm 的片段（其余在外部仓库）；未执行：

```c
/* 方法三：内核工作队列里的例程核心 */
use_mm(suprotect_work->mm);
suprotect_work->ret_value = do_mprotect_pkey(suprotect_work->start,
                                             suprotect_work->len,
                                             suprotect_work->prot, -1);
unuse_mm(suprotect_work->mm);
```

```c
/* 方法二：按 pid 取 task 与 mm */
pid_struct = find_get_pid(params.pid);
if (!pid_struct) return -ESRCH;
task = get_pid_task(pid_struct, PIDTYPE_PID);
if (!task) { ret = -ESRCH; goto out; }
mm = get_task_mm(task);
if (!mm) { ret = -ESRCH; goto out; }
/* find_vma(mm, addr) → vma->vm_flags；vma_set_page_prot；change_protection */
```

## 变体与关联

- 关联：ptrace 多线程附加与注入细节见 `[[code-analysis-dynamic-debugging-ptrace-multithread-attach-code-inject]]`；seccomp 返回 RET_TRACE 时自建 ptrace tracer 放行系统调用见 `[[binary-pwn-sandbox-escape-seccomp-ret-trace-ptrace-tracer-allow]]`。
- 变体：Windows 对应 `VirtualProtectEx`（有进程句柄参数，最简单）；非 seccomp 目标优先方法一（不改内核模块）。
- 变体：方法二/三中 `kallsyms` 取未导出符号的思路也用于 `set_memory_rw`/`set_memory_x` 等内核内存属性修改函数。
- 局限：方法二易随内核内部实现变化；方法一在 seccomp 下无效——这正是原文转向方法三的动机。

## 检测与防御

- 检测：新加载内核模块（`/proc/modules` 变化、模块签名不符）、内核线程使用 `use_mm`/`do_mprotect_pkey` 对非 current mm 调用的异常行为；可疑 ptrace（向可执行页写 `0f 05`、改 `rip` 并 `PTRACE_SYSCALL`）。
- 防御：最小权限（不需要 root 时不给；`kernel.modules_disabled=1`、强制模块签名、内核 lockdown）；限制 ptrace（Yama `ptrace_scope`）；seccomp 只作纵深防御，不能假设 root 下仍安全。
