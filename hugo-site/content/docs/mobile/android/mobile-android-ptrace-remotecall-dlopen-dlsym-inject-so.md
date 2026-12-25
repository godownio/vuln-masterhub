---
id: mobile-android-ptrace-remotecall-dlopen-dlsym-inject-so
title: Android ptrace 远程函数调用注入 SO：ptrace_call 劫持 PC 远程执行 mmap/dlopen/dlsym 并调入口函数（无 shellcode，LR=0 捕获返回）
type: scenario
domain: mobile
path: mobile/android
technique: ptrace-remotecall-dlopen-dlsym-inject
tags:
- android
- mobile
- ptrace
- process-injection
- dlopen
- dlsym
- arm32
- game-cheat
- reverse
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1312
  verified_at: '2026-12-15T22:08:45+08:00'
  notes: 已对照原文（含 ptraceInject.c/InjectModule.c 全文与 2 张截图）核对：PTRACE_ATTACH+GETREGS 保存 OriginalRegs、GetRemoteFuncAddr 按 /proc/<pid>/maps 基址换算 mmap(libc)/dlopen、dlsym、dlerror、dlclose(linker) 远程地址、ptrace_call 以 r0-r3/栈传参并改 ARM_pc（Thumb 位 1<<5 判定）、ARM_lr 置 0 后 waitpid 直至 stat==0xb7f(十进制 2943)、远程 mmap 页写 LibPath/FunctionName(ret+strlen+2)、dlsym 后调用入口(原文 0 参数)、PTRACE_SETREGS 恢复并 DETACH，均与原文代码一致；logcat 截图见 target com.testjni pid 30475 打印 Inject_entry Func is called、mmap 0xaf817000、dlopen 句柄 0xac8d2a84、dlsym 0xaf822c3c，maps 截图见 /data/libInjectModule.so 三段映射(基址 af822000)。未验证点：未在真机复跑；原文日志在 Recover Regs Success 后还打印 Set Regs Error（memcmp 校验不一致）再 detach，卡片未提及该异常。原文为 armeabi-v7a 注入工具，未写受影响版本区间，不设 affected_versions；无 CVE；无 sources 字段。
url: /docs/mobile/android/mobile-android-ptrace-remotecall-dlopen-dlsym-inject-so/
draft: false
kb_aliases:
- ptrace 远程调用注入
- ptrace_call dlopen dlsym
- 无 shellcode ptrace 注入
- 寄存器劫持远程函数调用
- ptrace 注入 so 并调用入口
---

## 一句话结论

在 root 的 ARM32 Android 环境下，`ptrace` attach 目标进程后不需要写 shellcode：保存原始 `pt_regs`，直接把 PC 劫持到远程的 `mmap`/`dlopen`/`dlsym` 地址、按 ARM 调用约定配好 r0–r3 参数即可让目标进程替攻击者分配内存、加载 SO 并调用其入口函数（`ptrace_call` 远程函数调用）；把 LR 置 0 让函数返回时触发 SIGSEGV 停下（`waitpid` 状态 `0xb7f`）以取回 r0 返回值，最后 `PTRACE_SETREGS` 恢复现场并 detach。文中把 `/data/libInjectModule.so` 注入 `com.testjni` 进程成功，logcat 打印出 `Inject_entry Func is called`。

## 原理

- **两条注入路线中的“远程函数调用”**：其一是在远程进程写 shellcode 再跳去执行；本篇用其二——直接把目标进程的 PC 改为已加载函数的地址（`/system/bin/linker` 里的 `dlopen`/`dlsym`/`dlerror`/`dlclose`、`/system/lib/libc.so` 里的 `mmap`），通过 `PTRACE_SETREGS` 填好 ARM 调用约定参数后 `PTRACE_CONT`，等价于“让目标进程自己替你调用这个函数”。
- **远程函数地址换算**：注入器与目标进程装载同一份 linker/libc，模块内偏移一致，`RemoteAddr = LocalFuncAddr - LocalModuleBase + RemoteModuleBase`；`GetModuleBaseAddr(pid, 模块名)` 读 `/proc/<pid>/maps` 匹配模块行取映射起始地址（`strtok` 按 `-` 切出起始二进制串再 `strtoul(...,16)`；本地模块用 `/proc/self/maps`）。`dlopen`/`dlsym`/`dlerror`/`dlclose` 属于 `linker`，`mmap` 属于 `libc`。
- **参数与返回值**：ARM 调用约定前 4 个参数放 r0–r3（`regs->uregs[0..3]`），更多参数则先把 `ARM_sp -= (num_params - i) * sizeof(long)` 再把参数写进远程栈（`ptrace_writedata`）；`ARM_pc = ExecuteAddr`；返回值在 r0，`ptrace_getret` 读 `regs->ARM_r0`。
- **返回捕获（LR=0 + 0xb7f）**：把 `ARM_lr` 置 0，被调函数执行完 `BX LR` 跳向 0 时触发 SIGSEGV 使进程停下；`waitpid(pid, &stat, WUNTRACED)` 等到 `stat == 0xb7f`（`0x7f | (11 << 8)`，stopped + SIGSEGV，日志中为十进制 2943）即说明远程调用已返回；循环里遇到其它信号导致的停止就 `PTRACE_CONT` 再等。
- **ARM/Thumb 位**：若目标函数地址最低位为 1，清掉该位并把 CPSR 的 T 位置 1（`1u << 5`）按 Thumb 解释，否则清 T 位按 ARM 解释（类似 `BX` 规则）。本例注入器与被注入 SO 均按 ARM 模式编译（`LOCAL_ARM_MODE := arm`）。
- **字符串必须写进远程内存**：`dlopen` 的 SO 路径与 `dlsym` 的函数名是目标进程要解引用的指针，注入器本地地址跨进程不可见；先用远程 `mmap(0, 0x1000, PROT_READ|WRITE|EXEC, MAP_ANONYMOUS|MAP_PRIVATE, 0, 0)` 要一页 RWX 内存，再 `ptrace_writedata`（按 `sizeof(long)` 分块 `PTRACE_POKETEXT`）写入，之后参数传的是该远程地址。
- **完整流程**：`PTRACE_ATTACH` + `waitpid` → `PTRACE_GETREGS` 保存 `OriginalRegs` → 远程 `mmap` 得 `RemoteMapMemoryAddr` → 写 LibPath → 远程 `dlopen(path, RTLD_NOW|RTLD_GLOBAL)` 得句柄（为 0 则远程调 `dlerror` 并读回错误串）→ 在 `RemoteMapMemoryAddr + strlen(LibPath) + 2` 写 FunctionName → 远程 `dlsym(handle, name)` 得入口地址 → 远程调用入口函数（原文 0 参数）→ `PTRACE_SETREGS` 恢复 `OriginalRegs`（`memcmp` 校验）→ `PTRACE_DETACH`。
- **进程定位与环境前提**：遍历 `/proc/<pid>/cmdline` 用 `strncmp` 匹配进程名取 pid；需要 root 或允许 ptrace 目标的权限，注入器与 SO 为 armeabi-v7a，代码仅支持 `__arm__`（`__i386__` 直接退出）。
- **结果验证**：原文 logcat 中目标进程 `com.testjni`（pid 30475）打印 `D/INJECT: Inject_entry Func is called`；`/proc/30475/maps | grep Module` 出现 `/data/libInjectModule.so` 的 `r-xp`/`r--p`/`rw-p` 三段，模块基址 `0xaf822000` 与日志 `Remote Process ModuleFunc Addr:0xaf822c3c` 吻合。

## 触发条件

- 目标为 root 的 ARM32 Android 设备（或等同可 ptrace 目标进程的环境），注入器可 attach 目标进程。
- 注入器与被注入 SO 架构匹配（`APP_ABI := armeabi-v7a`，ARM 模式编译）；注入器与目标进程加载同版本的 linker/libc（同模块内函数偏移一致）。
- 可把注入器与待注入 SO 放到设备可执行路径（原文 `/data/`，SO 在 `/data/libInjectModule.so`，注入器 chmod 777 后运行）。
- 目标是本地判定逻辑的应用（如手游），只要求“把一个 SO 塞进目标进程并调用其入口”这一原语成立。

## 利用步骤

1. 写注入器工程：`jni/Android.mk` 用 `BUILD_EXECUTABLE` 编译 `ptraceInject.c InjectModule.c`，`LOCAL_LDLIBS += -L$(SYSROOT)/usr/lib -llog`，`jni/Application.mk` 设 `APP_ABI := armeabi-v7a`，`ndk-build` 生成可执行文件。
2. 写被注入 SO 工程：`BUILD_SHARED_LIBRARY`、`LOCAL_ARM_MODE := arm`，入口函数如 `int Inject_entry()`（里面 `LOGD("Inject_entry Func is called")` 并执行外挂逻辑）。
3. 推送到设备并运行：SO 放 `/data/libInjectModule.so`，注入器 chmod +x 后以 root 执行；入口 `main` 中 `FindPidByProcessName("com.testjni")` 取 pid，再 `inject_remote_process(pid, "/data/libInjectModule.so", "Inject_entry", NULL, 0)`。
4. 注入器按“attach → 保存 regs → 远程 mmap → 写路径 → 远程 dlopen → 写函数名 → 远程 dlsym → 调入口 → 恢复 regs → detach”执行（见 PoC）。
5. 验证：`logcat` 看到目标进程打印 `Inject_entry Func is called`；`cat /proc/<pid>/maps | grep Module` 看到 `/data/libInjectModule.so` 已映射。

## PoC

```c
// 核心：ptrace 远程调用任意函数（ARM 调用约定）
int ptrace_call(pid_t pid, uint32_t ExecuteAddr, long *parameters, long num_params, struct pt_regs *regs)
{
    int i = 0;
    for (i = 0; i < num_params && i < 4; i++) regs->uregs[i] = parameters[i];   // r0-r3
    if (i < num_params) {                                                       // 多出的参数压远程栈
        regs->ARM_sp -= (num_params - i) * sizeof(long);
        ptrace_writedata(pid, (void *)regs->ARM_sp, (uint8_t *)&parameters[i], (num_params - i) * sizeof(long));
    }
    regs->ARM_pc = ExecuteAddr;
    if (regs->ARM_pc & 1) { regs->ARM_pc &= ~1u; regs->ARM_cpsr |= (1u << 5); } // Thumb
    else                  { regs->ARM_cpsr &= ~(1u << 5); }                    // ARM
    regs->ARM_lr = 0;                                                           // 返回 0 触发 SIGSEGV
    ptrace_setregs(pid, regs);
    ptrace_continue(pid);
    int stat = 0; waitpid(pid, &stat, WUNTRACED);
    while (stat != 0xb7f) { ptrace_continue(pid); waitpid(pid, &stat, WUNTRACED); } // 0xb7f=stopped+SIGSEGV
    ptrace_getregs(pid, regs);                                                  // 从 r0 读返回值
    return 0;
}

// 远程函数地址换算：同模块内偏移一致
void *GetRemoteFuncAddr(pid_t pid, const char *ModuleName, void *LocalFuncAddr)
{
    return (void *)((long)LocalFuncAddr - (long)GetModuleBaseAddr(-1, ModuleName)
                    + (long)GetModuleBaseAddr(pid, ModuleName));                // 基址读 /proc/<pid>/maps
}

// 注入主流程（节选）
ptrace_attach(pid);
ptrace_getregs(pid, &CurrentRegs);
memcpy(&OriginalRegs, &CurrentRegs, sizeof(CurrentRegs));

mmap_addr = GetRemoteFuncAddr(pid, "/system/lib/libc.so", (void *)mmap);
long pmmap[6] = {0, 0x1000, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_ANONYMOUS|MAP_PRIVATE, 0, 0};
ptrace_call(pid, (long)mmap_addr, pmmap, 6, &CurrentRegs);
void *RemoteMapMemoryAddr = (void *)ptrace_getret(&CurrentRegs);        // 远程 mmap 返回地址
ptrace_writedata(pid, RemoteMapMemoryAddr, LibPath, strlen(LibPath) + 1);

dlopen_addr = GetRemoteFuncAddr(pid, "/system/bin/linker", (void *)dlopen);
long pdlopen[2] = {(long)RemoteMapMemoryAddr, RTLD_NOW|RTLD_GLOBAL};
ptrace_call(pid, (long)dlopen_addr, pdlopen, 2, &CurrentRegs);
void *RemoteModuleAddr = (void *)ptrace_getret(&CurrentRegs);           // dlopen 句柄（0 则远程 dlerror）
// 把 FunctionName 写到 RemoteMapMemoryAddr + strlen(LibPath) + 2
dlsym_addr = GetRemoteFuncAddr(pid, "/system/bin/linker", (void *)dlsym);
long pdlsym[2] = {(long)RemoteModuleAddr, (long)FuncNameRemoteAddr};
ptrace_call(pid, (long)dlsym_addr, pdlsym, 2, &CurrentRegs);
void *RemoteModuleFuncAddr = (void *)ptrace_getret(&CurrentRegs);       // 入口函数地址
ptrace_call(pid, (long)RemoteModuleFuncAddr, FuncParameter, NumParameter, &CurrentRegs); // 调入口

ptrace_setregs(pid, &OriginalRegs);                                     // 恢复现场（memcmp 校验）
ptrace_detach(pid);
```

原文运行日志：attach pid 30475 → 远程 mmap 地址 `0xaf817000` → 远程 dlopen 句柄 `0xac8d2a84` → dlsym 得 `0xaf822c3c` → 目标进程打印 `Inject_entry Func is called` → `Recover Regs Success` → detach；`/proc/30475/maps` 出现 `/data/libInjectModule.so`。

## 变体与关联

- **shellcode 变体**：原文头文件另声明了 `inject_remote_process_shellcode`（未展开）——在远程内存写 ARM shellcode 调 dlopen/dlsym 再跳去执行，与 zygote 注入卡同思路。
- **关联**：[[mobile-android-zygote-ptrace-dlopen-injection]]（注入 zygote 并写 ARM32 shellcode，fork 后全应用继承；本卡是对单个应用进程用寄存器远程调用、无 shellcode，机制与目标不同）。
- **关联**：[[mobile-android-cocos2dx-ptrace-inline-hook-modify-arg-cheat]]（后续用同一 `inject_remote_process` 注入 inline hook SO，IDA 定位后改寄存器生成任意牌面）。
- **变体**：用 `PTRACE_SYSCALL` 触发远程 syscall 代替远程调用 libc `mmap`；用 `/proc/<pid>/mem` 或 `process_vm_writev` 替代 `PTRACE_POKETEXT` 写远程内存；arm64 需按 64 位 `user_pt_regs` 与 `SVC` 约定改写。
- **边界**：仅支持 ARM32（源码对 i386 直接退出）；注入器与目标进程的 linker/libc 版本差异过大时函数偏移不一致会崩溃；高版本 Android 的 SELinux 与 yama 限制会让 ptrace attach 失败；被注入 SO 的 Hook 冲突可能导致目标进程异常退出。

## 检测与防御

- **检测**：`/proc/<pid>/status` 中 `TracerPid` 非 0；目标进程 maps 出现非系统路径 SO（如 `/data/*.so`）；logcat 出现可疑 INJECT 日志；ptrace 行为表现为对目标进程 `PTRACE_ATTACH` 后连续 `GETREGS/SETREGS/CONT` 并把 PC 指向 linker/libc 的 `dlopen`/`dlsym`/`mmap` 地址、LR 置 0。
- **防御**：保持 SELinux enforcing（普通 app 无法 ptrace 其它 uid 进程）、不 root/不解锁 bootloader；应用侧检测调试器/注入与异常 SO 映射；对关键 .so 与代码段做完整性校验；限制 `/data` 下可执行文件。
- **注意**：本卡为攻击技术说明，未在真机复跑；测试需在授权环境进行。
