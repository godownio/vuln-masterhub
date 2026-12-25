---
id: mobile-android-zygote-cap-sys-admin-pivot-root-crash-dump-vold
title: zygote→vold 提权（CVE-2018-9488 链）：zygote 持初始 namespace CAP_SYS_ADMIN，unshare 新 mount namespace + pivot_root 绕过 mount 的 SELinux 检查，执行 crash_dump64 自动转入 crash_dump 域（新根下自供 /system/bin/linker64 的 ELF 解释器），其策略允许 ptrace 除 TCB 外几乎所有域且不含 vold → ptrace 接管 vold
type: scenario
domain: mobile
path: mobile/android
technique: zygote-pivot-root-crash-dump-ptrace-vold
tags:
- android
- selinux
- zygote
- crash-dump
- ptrace
- pivot-root
- cap-sys-admin
- privesc
- cve-2018-9488
cve:
- CVE-2018-9488
severity: high
confidence: high
status: verified
affected_versions: CVE-2018-9488（2018-09-01 补丁级别修复；原文 Pixel 2 实测）
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1425
  verified_at: '2026-12-20T13:21:53+08:00'
  notes: 已对照原文核对：zygote CAP_SYS_ADMIN 与三种用法、crash_dump64/32 的 domain_auto_trans(domain, crash_dump_exec, crash_dump)、crash_dump 策略 ptrace 排除 init/crash_dump/keystore/logd 而不含 vold、MS_NOSUID 与 PROCESS2__NOSUID_TRANSITION、AT_SECURE、DAC 限制均与原文一致；affected_versions 已按原文明确表述校正为 CVE-2018-9488 于 2018-09-01 补丁级别修复；PoC 为示意未在本机执行
url: /docs/mobile/android/mobile-android-zygote-cap-sys-admin-pivot-root-crash-dump-vold/
draft: false
kb_aliases:
- CVE-2018-9488
- zygote CAP_SYS_ADMIN pivot_root
- crash_dump 域 ptrace vold
- domain_auto_trans crash_dump_exec
- Android zygote 到 TCB 提权
- 新根目录自供 linker
---

## 一句话结论

虽然 zygote 设计要求“不属于 TCB”，但它拥有初始 user namespace 的 `CAP_SYS_ADMIN` 且 SELinux 允许使用：攻击者 unshare() 新建 mount namespace，用 `pivot_root()` 把进程根指向自己完全控制的目录（绕过本应施加在 mount() 上的 SELinux 检查），再执行 `/system/bin/crash_dump64`——其 `crash_dump_exec` 标签触发 `domain_auto_trans(domain, crash_dump_exec, crash_dump)`，内核按 ELF 的 PT_INTERP 相对新根加载 `/system/bin/linker64`（攻击者可提供自己的 linker），于是在 crash_dump 域执行任意代码；而 crash_dump 的 SELinux 策略允许对除 init、crash_dump、keystore、logd 之外的几乎所有域 `ptrace`，**vold 不在排除名单** → 直接 ptrace 接管 vold（内核等价/TCB）。

## 原理

- **zygote 的权限**：zygote 以 UID 0 运行，可任意切换 UID，并可执行到 system_server/应用域的动态 SELinux 转换；另有初始 user namespace 的 `CAP_SYS_ADMIN`（用于 mount() 和安装 seccomp 过滤器）。
- **直接用 CAP_SYS_ADMIN 的路线**（原文列举）：
  - 不设 NO_NEW_PRIVS 装 seccomp 过滤器再 execve 触发域转换，使 syscall 返回 0（open 得到 fd 0 等）——可行但“有点乱”；
  - 让内核把自己的文件当高优先级 swap 设备并制造内存压力，改换出的页面再让特权进程加载——不可预测、破坏内存取证、需 swap；
  - **pivot_root() 替换当前/新 mount namespace 的根**，绕过 mount() 本应做的 SELinux 检查（原文采用的路线；对新建 mount namespace 做不影响别的进程；rootfs 为 rootfs 文件系统时不适用）。
- **crash_dump 自动域转换**：Android 用 `/system/bin/crash_dump64`/`crash_dump32` 生成崩溃转储，其 SELinux 标签 `u:object_r:crash_dump_exec:s0`；任何域执行该标签文件都会触发 `domain_auto_trans(domain, crash_dump_exec, crash_dump)`（并置 AT_SECURE）。
- **为什么不能直接把自编二进制的标签设成 crash_dump_exec 再执行**：`vold` 挂载 USB 存储时硬编码了 `MS_NOSUID`，它会让带 setuid/file capabilities 的自动 SELinux 域转换失效（除非策略显式授予 `PROCESS2__NOSUID_TRANSITION` 豁免）。
- **pivot_root + 自供 linker**：unshare(CLONE_NEWNS) + pivot_root 到自控目录后执行 `crash_dump64`；内核解析其 ELF 头、读取 PT_INTERP（`/system/bin/linker64`），**相对进程根**加载链接器——攻击者在新根下放置自己的 linker，使"执行 crash_dump64"最终跑的是自己的代码，且进程已处于 crash_dump 域（AT_SECURE 也无法拦住静态/pivot 阶段）。
- **crash_dump 的 ptrace 权限**：报告时策略为 `allow crash_dump { domain -init -crash_dump -keystore -logd }:process { ptrace signal sigchld sigstop sigkill };` 及 `r_dir_file(crash_dump, domain)` —— 可 ptrace 几乎所有域（DAC 允许时），排除表里**没有 vold**；加之 crash_dump 不能用 CAP_SYS_PTRACE/CAP_SETUID，若只是普通 APP 注入 crash_dump 因 UID 不匹配仍打不了系统组件，但 zygote 本来是 UID 0，ptrace vold 的 DAC 检查可通过 → 接管 vold（TCB）。

## 触发条件

- 已在 zygote 上下文执行代码（前置：boot.oat 注入 + 崩溃重启）。
- 目标存在 crash_dump 域策略为上述宽松版本（未打补丁）；crash_dump64 crash_dump_exec 标签存在。
- 攻击者的文件系统（带自定标签、DAC 权限）已被挂载（前置 PrivateVolume），且 zygote 的 CAP_SYS_ADMIN 未被收窄。
- vold 不在 crash_dump 的 ptrace 排除名单（报告时如此）。

## 利用步骤

1. 在 zygote 代码中：`unshare(CLONE_NEWNS)` 新建 mount namespace（用 CAP_SYS_ADMIN）。
2. 准备一个自控目录树作为新根：包含 crash_dump64（带 `u:object_r:crash_dump_exec:s0` 标签，触发域转换）以及自制的 `/system/bin/linker64`。
3. `pivot_root(新根, 旧根挂载点)`，使进程根指向自控目录（绕过 mount 的 SELinux 检查）。
4. 执行 `/system/bin/crash_dump64`：内核按 PT_INTERP 相对新根加载自制 linker → crash_dump 域内任意代码执行。
5. 以 crash_dump 域 `ptrace()` 接管 vold（vold 不在排除名单；zygote 是 UID 0，DAC 检查通过），获得 TCB（内核等价）权限。

## PoC

```c
// 概念步骤（原文行为描述，非完整 PoC）
unshare(CLONE_NEWNS);                 // CAP_SYS_ADMIN，新建 mount namespace
// 准备新根：/system/bin/crash_dump64（标签 u:object_r:crash_dump_exec:s0）
//           /system/bin/linker64   （攻击者自己的 ELF 解释器）
pivot_root(new_root, put_old);        // 绕过 mount() 的 SELinux 检查
execve("/system/bin/crash_dump64", ...);
// 内核读 PT_INTERP=/system/bin/linker64（相对新根）→ 执行攻击者 linker
// 进程已在 crash_dump 域 → ptrace(vold) 接管 vold
```

```text
# crash_dump 域策略（报告时）
domain_auto_trans(domain, crash_dump_exec, crash_dump);
allow crash_dump { domain -init -crash_dump -keystore -logd }:process { ptrace signal sigchld sigstop sigkill };
r_dir_file(crash_dump, domain)
# vold 不在排除名单
```

说明：原文为 Project Zero OATmeal 研究报告的行为描述；未给完整 exploit 代码，本卡按原文整理，未在本机复现。

## 变体与关联

- 关联：[[mobile-android-zygote-boot-oat-dalvik-cache-injection]]（获得 zygote 执行的前置）、[[mobile-android-privatevolume-dmcrypt-key-prepopulate-ext4]]（可设 crash_dump_exec 标签/自控文件）、[[mobile-android-vold-sbin-request-key-usermode-helper-init]]（vold 之后的下一步：进 init 上下文）、[[mobile-android-init-modprobe-domain-trans-unsigned-kernel-module]]（最终内核代码执行）。
- 变体：pivot_root 绕过 mount 检查是“CAP_SYS_ADMIN 被 SELinux 限制在 mount() 上时”的通用思路（仅对新 mount namespace 生效）。
- 边界：crash_dump 策略若把 vold 加进排除表或收紧 ptrace 范围则不成立；zygote 无 CAP_SYS_ADMIN、无 MS_NOSUID 挂载可供切换等情况下需换思路；打 2018-09 补丁后该链被修。

## 检测与防御

- 检测：zygote 域进程调用 unshare/pivot_root/execve crash_dump64 的异常组合；crash_dump 域进程对 vold 发起 ptrace；crash_dump 进程的 link_map/映射与系统 linker 不符。
- 防御：打 Android 2018-09-01 补丁；收紧 crash_dump 域 ptrace 范围（排除更多 TCB 域）；zygote 不授予 CAP_SYS_ADMIN/seccomp 限制 mount 类 syscall；对 exploit 链各环节做 SELinux neverallow 审计。
