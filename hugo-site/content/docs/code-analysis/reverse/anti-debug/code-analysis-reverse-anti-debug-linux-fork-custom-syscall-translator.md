---
id: code-analysis-reverse-anti-debug-linux-fork-custom-syscall-translator
title: 父子进程私有 syscall 互检反调试：子进程用 12345/67890 收发、父进程 ptrace 翻译成 read/write，patch 回标准 syscall 即失效
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: linux-fork-custom-syscall-antidebug
tags:
- anti-debug
- ptrace
- syscall
- parent-child
- linux
- reverse
- patch
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1241
  verified_at: '2026-12-14T10:19:09+08:00'
  notes: 已对照原文全文与唯一架构图核对：fork+PTRACE_TRACEME/raise(SIGCONT)、父进程 waitpid+PTRACE_O_EXITKILL+PTRACE_SYSCALL 循环、orig_rax 比较 12345/67890 改写 SYS_read/SYS_write、寄存器三值轮换（rdi=rdx;rsi=rdi;rdx=rsi，卡内 PoC 注释已按原文代码修正）、WIFSTOPPED 互检均一致；架构图即原文 ptrace 系统调用跟踪示意图。原文未展示该示例运行输出，绕过（patch 回 read/write）为原文思路级，卡内已如实标注 confidence medium 与边界。dedup 重跑 top 候选均 related（ptrace gate-flow、POKEDATA、TRACEME patch 非同链）。未标注受影响版本，未设 versions。frontmatter 无 sources/source_url。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-linux-fork-custom-syscall-translator/
draft: false
kb_aliases:
- 自定义 syscall 反调试
- myread mywrite 反调试
- ptrace 翻译系统调用
- 父子进程互检
- 私有系统调用号
---

## 一句话结论

程序 fork 后，子进程用私有系统调用号（如 12345 读、67890 写）做输入输出，父进程用 ptrace 在每次 syscall 入口把私有号和参数改写成标准 `read`/`write` 再放行；这样父子进程逻辑强耦合——单 patch 掉 `ptrace(PTRACE_TRACEME)` 或某个检查，程序不会正常工作，必须同时识别翻译逻辑并把子进程调用改回标准 syscall（或 hook 翻译器）才能绕过。

## 原理

- 子进程先 `ptrace(PTRACE_TRACEME)`，再 `raise(SIGCONT)`；父进程 `waitpid` 等到停止后设置 `PTRACE_O_EXITKILL`，进入 `PTRACE_SYSCALL` 循环：子进程每次进入/退出系统调用都会被 SIGTRAP 暂停，父进程拿到控制权。
- 父进程 `PTRACE_GETREGS` 读 `orig_rax`（系统调用号）：
  - 等于私有写号（示例 67890）时，改写为 `SYS_write`，并把 rdi/rsi/rdx 按调用约定交换成 `(fd, buf, count)`；
  - 等于私有读号（示例 12345）时，改写为 `SYS_read` 并同样整理参数；
  - `PTRACE_SETREGS` 写回后继续，内核实际执行的是标准 read/write。
- 反调试效果来自耦合：子进程的 `myread`/`mywrite` 只是 `syscall(私有号, ...)` 的封装。若把子进程的 `PTRACE_TRACEME` patch 掉，父进程 `waitpid` 收不到 `WIFSTOPPED` 状态，走 `gg` 退出；即便绕过该检查，私有 syscall 在无人翻译时也会失败或行为异常，程序无法正常运行。
- 绕过思路：逆向父进程 tracer 循环中对 `orig_rax` 的常量比较与寄存器交换，得到“私有号 → 标准调用 + 参数顺序”的映射；把子进程封装里的私有调用号改回 `SYS_read`/`SYS_write` 并核对参数顺序，程序即可脱离翻译器运行；也可 hook/改写父进程翻译逻辑或直接在 tracer 中放行。

## 触发条件

- Linux ELF，存在 `fork` + `ptrace(PTRACE_TRACEME)` + 父进程 `PTRACE_SYSCALL`/`PTRACE_GETREGS`/`PTRACE_SETREGS` 循环；
- 子进程中 `syscall(...)` 使用明显非标准的调用号（如 12345、67890），或父进程代码中出现对 `orig_rax` 的非常量比较后交换 rdi/rsi/rdx；
- 子进程的正常输入输出依赖父进程翻译（去掉 tracer 后行为异常）。

## 利用步骤

1. 静态定位 `fork` 后的父子分支：子进程 `PTRACE_TRACEME` + `raise`，父进程 `waitpid` + `PTRACE_SYSCALL` 循环；
2. 在父进程中找 `orig_rax` 与常量的比较（示例 12345/67890），记录每个私有号映射到的标准调用及 rdi/rsi/rdx 交换方式；
3. 定位子进程 `myread`/`mywrite` 封装中的 `syscall` 指令与立即数；
4. 将私有调用号 patch 为 `SYS_read`/`SYS_write`（或 hook `syscall` 包装），必要时同时 patch 掉子进程的 `PTRACE_TRACEME` 检查；
5. 动态验证：无 tracer 情况下程序应能正常读写并走完主逻辑。

## PoC

子进程封装（私有调用号）：

```c
#define SYS_CALL_myread  12345
#define SYS_CALL_mywrite 67890

void myread(char *str, int len)  { syscall(SYS_CALL_myread,  str, len, 0); }
void mywrite(char *str)          { syscall(SYS_CALL_mywrite, str, strlen(str), 1); }
```

父进程翻译（关键判断）：

```c
ptrace(PTRACE_GETREGS, child_pid, 0, &regs);
if (regs.orig_rax == SYS_CALL_mywrite) {
    regs.orig_rax = SYS_write;
    /* 三寄存器轮换 tmp=rdx; rdx=rsi; rsi=rdi; rdi=tmp，使 (str,len,1) 变成 (fd,buf,count) */
    ptrace(PTRACE_SETREGS, child_pid, 0, &regs);
}
if (regs.orig_rax == SYS_CALL_myread) {
    regs.orig_rax = SYS_read;
    ptrace(PTRACE_SETREGS, child_pid, 0, &regs);
}
```

绕过即把子进程的 12345/67890 分别改回 `SYS_read`/`SYS_write` 并按调用约定调整参数；原文只给出思路（“逆明白后 patch 回 read/write”），未展示 patch 后的运行结果。

## 变体与关联

- **加强版**：定义更多私有 syscall、加入管道/共享内存与加密解密、叠加控制流混淆，进一步拉高逆向成本（原文建议方向）；
- **TRACEME 检查本身的绕过**：可用 gdb `catch syscall ptrace` 在 syscall 入口/返回两次停住，返回前 `set $rax=0` 让检查通过；或 patch 条件跳转、`LD_PRELOAD` 钩 ptrace（见 [[ctf-reverse-ptrace-traceme-patch-stack-selfdecrypt-dump]]）；
- **父子进程 ptrace 的其他用途**：父进程改写子进程 RIP 做控制流混淆（见 [[code-analysis-reverse-obfuscation-ptrace-parent-child-gate-flow]]）、PTRACE_POKEDATA 改写常量（见 [[ctf-reverse-ptrace-pokedata-child-constant-rewrite]]）；
- **组合探测**：同一程序常同时用 `/proc/self/status` 的 TracerPid、cmdline、LD_PRELOAD 等检查（见 [[code-analysis-reverse-anti-debug-linux-sandbox-environment-probes]]）。

## 检测与防御

- **检测（分析视角）**：`fork` + `PTRACE_SYSCALL` 循环 + 对 `orig_rax` 的非常量比较与 rdi/rsi/rdx 交换是核心信号；子进程出现 12345/67890 等非标准 syscall 号；去掉 tracer 后程序异常退出。
- **分析策略**：先还原“私有号 → 标准调用 + 参数顺序”映射，再在子进程侧 patch 回标准 syscall；无法 patch 时在 tracer 中直接放行或改翻译逻辑。
- **防御（实现视角）**：父子互检只能提高分析成本，用户态仍可被 patch/hook；不要把它当安全边界，敏感逻辑应结合服务端校验或硬件级保护。
- **边界**：本文绕过为思路级、未在原文验证；私有 syscall 号与参数顺序随实现变化，需按实际二进制重新确认。
