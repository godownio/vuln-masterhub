---
id: binary-pwn-sandbox-escape-seccomp-ret-trace-ptrace-tracer-allow
title: seccomp 返回 SECCOMP_RET_TRACE 的沙箱绕过：shellcode 内 fork 子进程、父进程自建 ptrace tracer 设 PTRACE_O_TRACESECCOMP，wait4 循环直接放行被禁的 open/openat/execve
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: seccomp-ret-trace-self-ptrace-traceseccomp-tracer-allow-bypass
tags:
- pwn
- seccomp
- sandbox
- ptrace
- traceseccomp
- ret-trace
- fork
- shellcode
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1049
  verified_at: '2026-12-10T18:50:39+08:00'
  notes: 已对照原文全文与8张图核对：seccomp-tools dump确认open/openat/execve/execveat与arch/x32检查均返回TRACE、其余ALLOW；exp主体为UAF泄露+largebin打IO_list_all+堆上伪造stderr/obstack+setcontext+mprotect起shellcode；shellcode内fork后父进程PTRACE_ATTACH/SETOPTIONS(PTRACE_O_TRACESECCOMP 0x80)/PTRACE_CONT直接放行子进程execve，图08拿到shell并echo *成功；卡片正确区分CVE-2022-30594(PTRACE_SEIZE+PT_SUSPEND_SECCOMP)为变体而非本exp主手法；cve留空、affected_versions未标注均合理
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-seccomp-ret-trace-ptrace-tracer-allow/
draft: false
kb_aliases:
- SECCOMP_RET_TRACE 沙箱绕过
- seccomp trace 动作逃逸
- PTRACE_O_TRACESECCOMP 放行
- 自建 ptrace tracer
- hard sandbox
- fork 父进程追踪子进程绕过 seccomp
- CVE-2022-30594 相关
---

## 一句话结论

当 seccomp 过滤器对被禁系统调用返回 `SECCOMP_RET_TRACE` 而不是 `SECCOMP_RET_KILL` 时，沙箱只有在“没有 tracer”时才真正拦截（返回 ENOSYS）；被沙箱限制的进程完全可以 fork 出子进程，由父进程 `PTRACE_ATTACH` 子进程并设置 `PTRACE_O_TRACESECCOMP`，此后子进程每次命中过滤规则的 syscall（如 open/openat/execve）都会以 `PTRACE_EVENT_SECCOMP` 通知父进程，父进程直接 `PTRACE_CONT` 即可让原 syscall 照常执行——过滤器形同虚设，子进程拿到 shell 后照常读文件。

## 原理

- **TRACE 动作的语义**：seccomp 过滤规则命中时内核按返回动作处理。`KILL`/`KILL_PROCESS` 直接杀进程；`ERRNO` 返回错误；而 `SECCOMP_RET_TRACE` 是“把决定权交给 ptrace 调试器（tracer）”：内核在执行 syscall 前尝试通知 tracer，tracer 可把系统调用号改成 -1 跳过、改成其它调用、或伪造返回值；**tracer 什么都不改直接继续时，原 syscall 正常执行**。若没有 tracer（或 tracer 未请求该事件），syscall 不执行并返回 ENOSYS。
- **有 tracer 才有放行**：tracer 必须通过 `ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACESECCOMP)` 显式请求，内核才会发出 `PTRACE_EVENT_SECCOMP`；未请求时 TRACE 仍按无 tracer 处理返回 ENOSYS。因此攻击者的父子进程需完整走一遍 ptrace 握手。
- **为什么沙箱失效**：过滤器是“问 tracer 能不能执行”，而 tracer 恰恰是攻击者自己 fork 出来的父进程，它对所有事件都直接回“继续”，于是被禁的 open/openat/execve 全部被执行。seccomp 过滤器随 fork 与 execve 继承，子进程 execve 成 /bin/sh 后仍在过滤器中，但它同时也仍在父进程的 ptrace 追踪之下，后续 shell 发起的 openat 同样被父进程一一放行。
- **不代表旧内核专属**：Linux 4.8 之前 tracer 改 syscall 号后不再重跑 seccomp，4.8+ 会对改号后的调用重新检查；本手法不修改系统调用号、只“继续”，所以在新旧内核上都成立。
- **与 CVE-2022-30594 的区别**：该 CVE（<5.17.2）是 `PTRACE_SEIZE` 路径未正确限制设置 `PT_SUSPEND_SECCOMP`，使 tracer 能直接暂停 tracee 的 seccomp 过滤器（此后连 TRACE 事件都不再产生）；它是另一条互补路径，本文 exp 实际用的是 TRACE + 自建 tracer 放行。
- **本题的其余链条只负责把 shellcode 跑起来**：程序无 PIE 限制的 UAF（free 不置空、edit 按记录长度写、show 可读已释放块）先泄露 libc 与堆地址；再用 largebin attack 改 `_IO_list_all`，在堆上伪造 stderr 结构（House of obstack：伪 FILE + `_IO_obstack_jumps` vtable），经 `setcontext+61` 跳到 SigreturnFrame，先 `mprotect(heap, 0x1000, 7)` 把堆页变成可执行，再落到紧随其后的 shellcode。

## 触发条件

- seccomp 过滤器对关键 syscall（本题为 open、openat、execve、execveat，以及 arch 非 x86_64 / x32 号段检查）返回 `SECCOMP_RET_TRACE`，而不是 KILL/KILL_PROCESS/ERRNO/TRAP。
- 过滤器允许 fork/clone、ptrace、wait4（本题除上述文件打开与 exec 族外全部 ALLOW）。
- 攻击者已能执行任意 shellcode（需先完成堆利用链或其它控制流劫持）；NX 环境下先用 mprotect 等把承载 shellcode 的页改为可执行。
- 若走 CVE-2022-30594 变体：内核 <5.17.2 且攻击者可对目标执行 ptrace。

## 利用步骤

1. UAF 泄露：free 两个大块后 show 已释放块读 unsorted fd 得到 libc 基址；再借堆指针低字节/页对齐读 heap 基址。
2. largebin attack：改已释放大块的 bk/nextsize 等字段，把 `_IO_list_all` 指向堆上伪造的 FILE；随后编辑堆块伪造 stderr 结构（`_IO_obstack_jumps` + 伪 FILE 字段 + 触发时经 `setcontext+61` 进入的 SigreturnFrame）。
3. 布置 frame：`rdi=heap_base, rsi=0x1000, rdx=7, rip=mprotect, rsp=rop_addr`；payload 为 fake_file + frame + 返回地址 + shellcode，退出菜单触发 IO 流刷新执行 mprotect 并跳到 shellcode。
4. shellcode 先 `fork()`：
   - 父进程：`PTRACE_ATTACH(child)` → `wait4(child)` 等 attach 停止 → `PTRACE_SETOPTIONS(child, 0, PTRACE_O_TRACESECCOMP)` → `PTRACE_CONT(child)`，随后死循环 `wait4 → PTRACE_CONT`（本题代码在循环里还重复设置选项）。
   - 子进程：先 `nanosleep` 数秒等父进程 attach 完成，再 `execve("/bin/sh", NULL, NULL)`；该 execve 命中 TRACE 规则，由父进程放行后用 shell 读文件（如 `echo *`、`cat cheese_list.txt`）。
5. 之后 shell 里所有被禁 syscall 持续由父进程循环放行，沙箱不再构成限制。

## PoC

shellcode 关键骨架（x86_64，节选）：

```asm
    mov rax, 57            ; fork
    syscall
    test rax, rax
    js _exit
    cmp rax, 0
    je  child              ; 子进程
parent:
    mov r8, rax            ; 子 PID
    mov rax, 101           ; ptrace(PTRACE_ATTACH, pid, 0, 0)
    mov rdi, 0x10
    xor rdx, rdx
    xor r10, r10
    syscall
loop:
    mov rax, 61            ; wait4(child) 等事件/停止
    syscall
    mov rax, 101           ; ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACESECCOMP)
    mov rdi, 0x4200        ; PTRACE_SETOPTIONS
    mov rsi, r8
    xor rdx, rdx
    mov r10, 0x80          ; PTRACE_O_TRACESECCOMP
    syscall
    mov rax, 101           ; ptrace(PTRACE_CONT, pid, 0, 0) —— 不做任何修改
    mov rdi, 0x7
    mov rsi, r8
    xor rdx, rdx
    xor r10, r10
    syscall
    jmp loop
child:
    ; 先 nanosleep 5s 给父进程时间 attach，再 execve("/bin/sh", 0, 0)
```

过滤器（seccomp-tools dump）关键分支：arch != x86_64、A >= 0x40000000、open、openat、execve、execveat → `return TRACE`；其余 `return ALLOW`。

## 变体与关联

- CVE-2022-30594 变体：内核 <5.17.2 的 `PTRACE_SEIZE` 路径可绕过对 `PT_SUSPEND_SECCOMP` 的设置限制，tracer 用 `PTRACE_O_SUSPEND_SECCOMP` 直接暂停 tracee 的 seccomp（之后不再产生 TRACE 事件）；与本文“TRACE + 直接放行”互为替代，不依赖过滤器动作选型，但依赖内核漏洞。
- 内核 5.4 无 openat2（5.6+ 才提供），故不能走 openat2 读文件；版本信息由原文说明。
- 关联 [[binary-pwn-sandbox-escape-seccomp-inverted-blocklist-openat-sendfile]]（黑名单写漏 syscall 的另一类 seccomp 绕过）、[[binary-pwn-sandbox-escape-seccomp-openat2-pipe-splice]]（openat2/splice 绕过），以及 largebin→`_IO_list_all` FSOP 链如 [[binary-pwn-heap-glibc235-overflow-largebin-io-list-all-wide-file-orw]]、[[binary-pwn-heap-largebin-io-list-all-wide-file-setcontext-orw]]；House of obstack 细节原文未展开，本卡不展开。
- 边界：过滤器若改为 KILL_PROCESS/ERRNO/TRAP，或 tracer 必须来自沙箱外部受信进程、tracee 不允许 fork/ptrace，则本手法失效。

## 检测与防御

- 沙箱编写：除非确实需要外部受信 supervisor，seccomp 规则动作应使用 `SECCOMP_RET_KILL_PROCESS`/`SECCOMP_RET_ERRNO`/`SECCOMP_RET_TRAP`，不要用 `SECCOMP_RET_TRACE`；TRACE 的存在前提应是 tracer 由沙箱体系自己持有。
- 若必须 TRACE：禁止 tracee 创建进程（clone/fork/vfork）、禁止 ptrace 全家（含 PTRACE_TRACEME/ATTACH/SEIZE）与 wait4，或用 no_new_privs + 自身过滤规则把这些 syscall 一并拦死，确保被限制进程无法自建 tracer。
- 内核侧：升级到 ≥5.17.2 修复 CVE-2022-30594，限制未授权进程设置 `PTRACE_O_SUSPEND_SECCOMP`；检测异常的自追踪关系（父进程对刚 fork 子进程立即 PTRACE_ATTACH/SETOPTIONS(TRACESECCOMP) 并循环 wait4/CONT）。
- 行为检测：利用载荷通常包含 fork + ptrace(0x10/0x4200) + wait4 的固定 syscall 序列，且 tracee 在 attach 后立即 execve，可作为 seccomp 逃逸特征。
