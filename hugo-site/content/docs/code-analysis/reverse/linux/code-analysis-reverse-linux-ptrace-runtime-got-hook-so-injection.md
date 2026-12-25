---
id: code-analysis-reverse-linux-ptrace-runtime-got-hook-so-injection
title: ptrace 运行时 hook 与 so 注入：attach 已运行进程，link_map 解析符号、__libc_dlopen_mode 注入 hook.so 后改 GOT
type: scenario
domain: code-analysis
path: code-analysis/reverse/linux
technique: ptrace-runtime-got-hook-so-injection
tags:
- linux
- ptrace
- hook
- got
- link-map
- elf
- injection
- userland
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1239
  verified_at: '2026-12-14T09:43:42+08:00'
  notes: 已对照原文与图01-04核对：LD_PRELOAD 覆盖 sleep（图01）、hook2 计数 11 次并转发真实 sleep（图02）、ptrace 运行时改 puts GOT 后输出 hook puts!（图03）、注入 SO 的 constructor/destructor 输出（图04）。卡内五步流程（attach 保存现场→link_map 经 PT_DYNAMIC/DT_PLTGOT/GOT[1] 定位→__libc_dlopen_mode 注入 hook.so、0x666 触发 SIGSEGV 收回控制→.rel.plt 找 r_offset 改 GOT→恢复 detach）与原文代码/运行日志一致；rip=dlopen_addr+2、rsi=RTLD_NOW|RTLD_GLOBAL|RTLD_NODELETE 等细节均正确。未验证点：未复跑 hook3；原文 Ubuntu 16.04 x86_64 为测试环境、32 位未实现，未设 affected_versions。
url: /docs/code-analysis/reverse/linux/code-analysis-reverse-linux-ptrace-runtime-got-hook-so-injection/
draft: false
kb_aliases:
- ptrace hook
- Linux 运行时 hook
- GOT 表 hook
- link_map 遍历找符号
- __libc_dlopen_mode 注入
- 运行中进程 so 注入
- constructor 注入代码
---

## 一句话结论

对已运行、无法再用 LD_PRELOAD 的 64 位 Linux 进程，可以 ptrace attach 后直接读写目标内存：从 ELF 头经 `PT_DYNAMIC`、`DT_PLTGOT` 取 GOT[1] 得到 `link_map` 链表，遍历各共享库的 `.dynamic`/符号表解析出 `__libc_dlopen_mode` 与目标函数地址，改寄存器调用 `__libc_dlopen_mode` 把 hook.so 注入目标地址空间（用返回到非法地址 `0x666` 触发 SIGSEGV 收回控制），再把目标函数 GOT 重定位表项改指向 hook.so 中的新函数，恢复现场并 detach，完成运行时 hook；hook.so 用 constructor/destructor 还能在注入/卸载时执行任意代码。

## 原理

- **为什么不用 LD_PRELOAD**：`LD_PRELOAD` 只在进程启动前由动态链接器装载，只能作用于新启动的程序；对已运行进程，只能由外部通过 ptrace 修改其内存与寄存器。
- **LD_PRELOAD 基础**：把自定义 so 放进 `LD_PRELOAD`，加载器会在 libc 之前装载它，同名符号（如 `sleep`）被自定义实现覆盖；用 `dlsym(RTLD_NEXT, "sleep")` 取得装载顺序中的下一个真实实现，即可在 hook 里记录/修改参数后再调用原函数，不破坏程序逻辑。
- **定位 link_map**：64 位 ELF 的 GOT 前三项有固定含义——GOT[0] 指向 `.dynamic`、GOT[1] 指向已加载库链表头 `struct link_map`、GOT[2] 是 `_dl_runtime_resolve`。从 image base（非 PIE 通常 0x400000）读 ELF 头 → program headers → `PT_DYNAMIC` → `DT_PLTGOT` 找到 GOT，再读 GOT[1] 即得 link_map。
- **解析符号地址**：`link_map` 有 `l_addr`（库装载基址）、`l_name`、`l_ld`（指向该库 `.dynamic`）、`l_next/l_prev`；沿 `l_next` 遍历，从每个库的 `.dynamic` 取 `DT_SYMTAB`/`DT_STRTAB`，逐个比较符号名，命中且 `st_value != 0` 时真实地址 = `l_addr + st_value`（`st_value == 0` 是未定义/重定位占位，跳过）。
- **注入 so**：目标程序通常不导入 `dlopen`，改找 libc 内部同参数函数 `__libc_dlopen_mode`。先保存原寄存器与栈数据，把 hook.so 路径写到栈上、`rdi` 指向路径、`rsi` 置 `RTLD_NOW|RTLD_GLOBAL|RTLD_NODELETE`、`rip` 指向 `__libc_dlopen_mode`，并把栈上的返回地址改成非法地址 `0x666`；目标继续运行后 dlopen 返回即跳 0x666 触发 SIGSEGV，tracer 借 `waitpid` 重新拿回控制，恢复现场。
- **改 GOT**：在 `.rel.plt`（`DT_JMPREL`）中按符号名找到目标函数的 `r_offset`（GOT 槽地址），把该槽内容改写为注入后解析出的 hook.so 新函数地址；原函数逻辑不再被调用，但 hook 函数内可自行调用真实实现。
- **代码注入**：hook.so 中 `__attribute__((constructor))` 在装载时执行、`__attribute__((destructor))` 在卸载时执行，等于在目标进程内运行任意初始化代码（可起线程/子进程、读环境、写文件）。
- **边界**：原文实现只支持 64 位、按非 PIE 的 0x400000 假设；PIE/静态链接需调整基址或另行处理；ptrace 需要相同 UID 或 root，并受 Yama `ptrace_scope`、seccomp 限制。

## 触发条件

- 攻击者已在目标主机上获得代码执行（相同用户或 root），可对目标进程 ptrace。
- 目标为 64 位动态链接 ELF，且未被 seccomp/Yama 完全禁止 ptrace。
- 目标函数经 PLT/GOT 调用（动态链接导入符号），静态链接或内联调用无法用 GOT 改写命中。
- 需要注入的 hook.so 与目标同架构。

## 利用步骤

1. `ptrace(PTRACE_ATTACH)` attach 目标 pid，`waitpid` 后立即保存全部寄存器（detach 时还原）。
2. 读取目标 image base 处 ELF 头 → program headers → `PT_DYNAMIC` → `DT_PLTGOT` 得到 GOT，再读 GOT[1] 得到 link_map。
3. 遍历 link_map，解析出目标函数与 `__libc_dlopen_mode` 的真实地址。
4. 保存栈数据与寄存器，改写栈上返回地址为 `0x666`，设置 `rdi=hook.so 路径`、`rsi=装载标志`、`rip=__libc_dlopen_mode`，`PTRACE_SETREGS` 后 `PTRACE_CONT`。
5. `waitpid` 捕获 SIGSEGV 后恢复寄存器与栈，hook.so 已装入目标地址空间。
6. 在 link_map 中解析 hook.so 里的新函数地址；遍历 `.rel.plt` 找到目标函数的 GOT 槽并改写为新地址。
7. 还原寄存器/栈并 detach，目标继续运行且调用已转向 hook 函数。
8. 如只需注入代码，hook.so 内用 constructor 在装载时执行逻辑即可。

## PoC

```bash
# hook3：ptrace hook 工具；hook_so.so：含 newputs 的注入库
sudo ./hook3 ./hook_so.so puts newputs <target_pid>
```

关键改写点（骨架）：

```c
/* 注入：让目标调用 __libc_dlopen_mode(path, RTLD_NOW|RTLD_GLOBAL|RTLD_NODELETE) */
regs.rdi = (Elf_Addr)path_on_stack;
regs.rsi = RTLD_NOW | RTLD_GLOBAL | RTLD_NODELETE;
regs.rip = dlopen_addr + 2;
ptrace(PTRACE_SETREGS, pid, NULL, &regs);
ptrace(PTRACE_CONT, pid, NULL, NULL);

/* hook：把目标函数 GOT 槽改成 hook.so 中的新函数地址 */
ptrace_setdata(pid, old_rel_addr, &new_sym_addr, sizeof(Elf_Addr));
```

hook.so 注入代码示例：

```c
__attribute__((constructor)) void loadMsg(void) {
    puts("hook.so has been injected!");
}
__attribute__((destructor)) void exitMsg(void) {
    puts("bye bye~");
}
```

说明：原文在 Ubuntu 16.04 x86_64 实测——`puts` 被 hook 后输出 `hook puts! hello?`，注入库 constructor/destructor 也按预期执行（截图与运行日志一致）；32 位未实现。

## 变体与关联

- 变体（启动前 hook）：`LD_PRELOAD=./hook.so ./target` 覆盖同名符号，配合 `dlsym(RTLD_NEXT, name)` 调用真实实现；适合新启动进程，不能作用于已运行进程。
- 关联：[[pentest-persistence-linux-ld-preload-watchdog-selfrelaunch]]——`/etc/ld.so.preload` 全局预加载恶意库的持久化用法。
- 关联：[[code-analysis-reverse-linux-elf-self-got-read-memfrob-hijack]]——构建期改自身 GOT 的静态注入，本卡是运行期 ptrace 改 GOT。
- 关联：[[code-analysis-reverse-linux-elf-dt-needed-dependency-autoload]]——加载器按 DT_NEEDED 自动加载外挂 so 的加载期注入。
- 关联：[[code-analysis-reverse-linux-syscall-table-kernel-module-hook]]——内核模块层面的系统调用 hook（本卡为用户态）。
- 边界：静态链接、seccomp 禁 ptrace、Yama `ptrace_scope=3`、目标无动态导入符号时失效；PIE 基址需先解析实际加载地址。

## 检测与防御

- 检测：`/proc/<pid>/status` 的 `TracerPid` 非 0；audit 记录 ptrace 系统调用；目标进程 `maps` 中出现新的、非包管理的 so；进程在运行中被 dlopen 未知库后出现异常网络/exec 行为。
- 检测：hook.so 的 constructor 行为（进程启动后突然写文件、起子进程）；GOT 指向的地址落在匿名映射或非常规路径 so 中。
- 防御：Yama `kernel.yama.ptrace_scope=2/3`、seccomp 过滤 ptrace、去除 CAP_SYS_PTRACE、hidepid 挂载 `/proc`；对加载的共享库做完整性/白名单校验；EDR 类工具监控 ptrace attach 与内存写入。
