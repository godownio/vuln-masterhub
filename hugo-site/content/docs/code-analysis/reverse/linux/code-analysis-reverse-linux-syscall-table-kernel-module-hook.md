---
id: code-analysis-reverse-linux-syscall-table-kernel-module-hook
title: Linux 5.x x86_64 内核模块 hook 系统调用：kallsyms_lookup_name 或 MSR_LSTAR→entry_SYSCALL_64→do_syscall_64 特征码定位 sys_call_table，改 PTE 去写保护后替换表项
type: scenario
domain: code-analysis
path: code-analysis/reverse/linux
technique: linux-kernel-module-syscall-table-hook
tags:
- linux
- kernel
- kernel-module
- rootkit
- syscall
- hook
- pte
- kallsyms
- x86-64
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1233
  verified_at: '2026-12-14T08:33:07+08:00'
  notes: 已对照原文全文与5张图核对；kallsyms_lookup_name 与 MSR_LSTAR 到 do_syscall_64 特征码两条定位路径、PTE 去写保护、表项替换均与原文及 gdb/insmod 截图一致（sys_call_table 地址经 /proc/kallsyms 校验）；修正原文未输出 mkdir 目录名的表述，并将 PoC 中直接 printk 用户态指针改为 copy_from_user 后打印；Linux 5.0.3 为测试环境版本，未填 affected_versions 正确
url: /docs/code-analysis/reverse/linux/code-analysis-reverse-linux-syscall-table-kernel-module-hook/
draft: false
kb_aliases:
- sys_call_table hook
- 内核模块 hook 系统调用
- rootkit 系统调用 hook
- kallsyms_lookup_name sys_call_table
- MSR_LSTAR 特征码扫描
- do_syscall_64 定位 sys_call_table
- set_pte_atomic 去写保护
---

## 一句话结论

root 加载内核模块后，先定位 `sys_call_table`（`kallsyms_lookup_name` 直接取，或 `rdmsrl(MSR_LSTAR)` 取 `entry_SYSCALL_64`、按 `48 89 e6 e8` 特征码找到 `call do_syscall_64`、再在其体内按 `48 8b 04 fd` 特征码取出 `mov rax,[rdi*8+disp32]` 的偏移还原表地址），再用 `lookup_address` + `set_pte_atomic(pte_mkwrite)` 去掉只读页保护，把 `_sys_call_table[__NR_xxx]` 替换为自定义函数并在其中调用原函数，即可 hook 任意系统调用（如 mkdir/execve）；卸载时还原表项与页保护。

## 原理

- **分派路径**：x86_64 下用户态 `syscall` 指令进入 `entry_SYSCALL_64`（其地址存于 MSR `0xc0000082`，即 `MSR_LSTAR`）；该函数把 `nr` 放进 `rdi`、`regs` 放进 `rsi` 后 `call do_syscall_64`；Linux 5.x 的 `do_syscall_64` 内 `regs->ax = sys_call_table[nr](regs)`，即按系统调用号索引函数指针表。
- **只读保护**：`sys_call_table` 位于内核只读页，直接写入会触发页错误。模块中用 `lookup_address((unsigned long)_sys_call_table, &level)` 找到对应 PTE，`set_pte_atomic(pte, pte_mkwrite(*pte))` 置 `_PAGE_RW` 后可写；卸载时 `set_pte_atomic(pte, pte_clear_flags(*pte, _PAGE_RW))` 恢复。
- **定位方法一**：`kallsyms_lookup_name("sys_call_table")`（Linux 5.0.3 可用；该符号在 5.7 之后不再导出，需改用下列方法）；root 也可直接 `cat /proc/kallsyms | grep sys_call_table`，或改内核 `EXPORT_SYMBOL(sys_call_table)`。
- **定位方法二（未导出时）**：`rdmsrl(MSR_LSTAR, lstar)` 得到 `entry_SYSCALL_64`；在首屏内扫描 `48 89 e6 e8`（`mov rsi,rsp; call rel32`），`rel32` 相对下一条指令算出 `do_syscall_64`；在 `do_syscall_64` 内扫描 `48 8b 04 fd`（`mov rax,[rdi*8+disp32]`），`disp32` 即 `sys_call_table` 的低 32 位偏移，与内核高半区 `0xffffffff00000000` 组合还原完整地址（内核 text/data 地址高位固定）。
- **为什么可行**：`sys_call_table` 是函数指针数组，替换表项后所有进程经该系统调用都会先进入攻击者函数；在被 hook 函数内调用保存的原函数即可保持功能正常。文章在 Linux 5.0.3 x86_64 上调试通过，hook `mkdir` 成功触发自定义函数并完成目录创建（原文 `printk(pathname)` 直接打印用户态指针，目录名未输出；需 `copy_from_user` 后再打印），`execve` 场景演示了同样的表定位流程。

## 触发条件

- root 权限且内核允许加载模块（`insmod`）；未启用强制模块签名时，`dmesg` 会提示 `module verification failed` / tainting kernel 但模块仍能加载。
- x86_64 Linux 5.x；`entry_SYSCALL_64`/`do_syscall_64` 的指令特征码随内核版本与编译选项变化，需按目标内核实际反汇编核对。
- 未部署内核内存完整性监控（如 sys_call_table 表项比对、kprobe 告警）。

## 利用步骤

1. 准备与目标内核版本一致的内核头文件，用 `obj-m` Makefile 编译模块。
2. 获取 `sys_call_table`：`kallsyms_lookup_name`，或按 `MSR_LSTAR → entry_SYSCALL_64 → do_syscall_64 → sys_call_table` 特征码扫描（可用 gdb 对 vmlinux 先确认字节序列）。
3. `lookup_address` 取 PTE，`set_pte_atomic(pte, pte_mkwrite(*pte))` 去写保护。
4. 保存 `old_mkdir = _sys_call_table[__NR_mkdir]`，替换为 `hooked_mkdir`（内部调用 `old_mkdir`）。
5. `insmod` 加载模块，执行 `mkdir path` 触发 hook（printk 输出、目录照常创建）。
6. `rmmod` 时恢复表项并恢复 PTE 只读。

## PoC

```c
// 定位（未导出符号时）
rdmsrl(MSR_LSTAR, lstar);                       // entry_SYSCALL_64
// 扫描 48 89 e6 e8，取 e8 后的 rel32，target = (char*)hit + 3 + 5 + rel32
// 在 do_syscall_64 内扫描 48 8b 04 fd，disp32 = *(u32*)(hit+4)
_sys_call_table = (void*)(0xffffffff00000000UL | disp32);

// 去写保护并替换表项
pte = lookup_address((unsigned long)_sys_call_table, &level);
set_pte_atomic(pte, pte_mkwrite(*pte));
old_mkdir = (old_mkdir_t)_sys_call_table[__NR_mkdir];
_sys_call_table[__NR_mkdir] = (sys_call_ptr_t)hooked_mkdir;

// hook 函数：取参数后调用原函数（用户态指针不能直接 printk %s，需 copy_from_user）
asmlinkage long hooked_mkdir(const char __user *pathname, umode_t mode) {
    char name[256] = {0};
    if (!copy_from_user(name, pathname, sizeof(name) - 1))
        printk("hooked sys_mkdir(), name: %s\n", name);
    return old_mkdir(pathname, mode);
}
```

实现细节：`rel32` 与 `disp32` 均为 32 位、需注意有符号/无符号扩展与指针宽度（文章明确踩过该坑）；可先用 `/proc/kallsyms` 中的 `sys_call_table`/`do_syscall_64` 地址校验扫描结果。

## 变体与关联

- 也可内联 hook `entry_SYSCALL_64` 起始几个字节（jmp/改写指令），但 Linux 5.x 改为 `call do_syscall_64` 后需先定位后者。
- hook `execve` 可做 rootkit 命令拦截；hook `mkdir`/`unlink`/`getdents` 等可实现文件隐藏与行为篡改，影响全系统所有进程。
- 用户态同类 hook（LD_PRELOAD 劫持 libc、ptrace 注入、PLT 断点）只影响单个进程，本方法在内核态覆盖全部系统调用。

## 检测与防御

- 强制模块签名 + Secure Boot + 内核 lockdown，拒绝未签名模块（文章环境仅告警未拒绝，属可被利用的配置）。
- `kptr_restrict`/`dmesg_restrict` 限制地址与日志泄露（root 仍可读 kallsyms）。
- 完整性监控：定期比对 `sys_call_table` 表项与 `System.map`/vmlinux 符号；监控 `init_module`/`finit_module` 与内核代码段/只读页写操作；对 `do_syscall_64` 分派异常做 kprobe/eBPF 检测。
- 排查：`dmesg` 中 `module verification failed`、`tainting kernel`；`lsmod`/`/sys/module` 中的可疑模块；内核函数入口字节与官方镜像不一致。
