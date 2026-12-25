---
id: mobile-android-vold-sbin-request-key-usermode-helper-init
title: vold→init 上下文：把自控 ext4（无 MS_NOSUID）挂到 /sbin 并放上 /sbin/request-key，调用 request_key() 触发内核 usermode helper，借 domain_auto_trans(kernel, init_exec, init) 以 init 域执行攻击者文件（CVE-2018-9488 链）
type: scenario
domain: mobile
path: mobile/android
technique: request-key-usermode-helper-init-context-transition
tags:
- android
- selinux
- usermode-helper
- request-key
- init
- vold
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
  verified_at: '2026-12-20T13:21:55+08:00'
  notes: 已对照原文核对：domain_auto_trans(kernel, init_exec, init)、usermode helper 机制与 /sbin/request-key 硬编码路径（CONFIG_STATIC_USERMODEHELPER_PATH）、在 vold 中挂载无 MS_NOSUID 的 /sbin ext4 后 request_key() 进入 init 域均与原文一致；affected_versions 已按原文明确表述校正为 CVE-2018-9488 于 2018-09-01 补丁级别修复；PoC 为示意未在本机执行
url: /docs/mobile/android/mobile-android-vold-sbin-request-key-usermode-helper-init/
draft: false
kb_aliases:
- request_key 提权 init 域
- usermode helper init_exec 转换
- /sbin/request-key 挂载替换
- Android init 上下文执行
- domain_auto_trans kernel init_exec init
- vold 挂载 /sbin
---

## 一句话结论

Android 上没有从 vold 直接进入 init 进程的简单办法，但 SELinux 允许 `domain_auto_trans(kernel, init_exec, init)`：只要**内核上下文**执行一个带 `init_exec` 标签的文件（且在未用 MS_NOSUID 挂载的文件系统上）就会转到 init 域。攻击者在 vold 上下文中把自控 ext4 挂到 `/sbin`（vold 挂载不带 MS_NOSUID），放入自己的 `/sbin/request-key`（`u:object_r:init_exec:s0` 标签），然后调用 `request_key()`——内核用 usermode helper 机制以 init 上下文执行 `/sbin/request-key`，成功进入 init 域。

## 原理

- **目标**：从 vold（TCB）再进一步到 init 上下文——vold 到真正 init 进程没有简单办法，但有“以 init 上下文执行代码”的 SELinux 转换规则。
- **kernel → init 自动转换**：`system/sepolicy private/kernel.te` 中 `domain_auto_trans(kernel, init_exec, init)` —— 内核域执行 `init_exec` 标签文件即自动转入 init 域。
- **usermode helpers（内核替用户态跑程序）**：Linux 内核在某些场景把操作委托给用户态程序（coredump、加载密钥材料到内核、DNS 查找……）。特别是查找不存在的密钥时（如 `request_key()`），内核会调用 `/sbin/request-key`（路径硬编码，仅能通过内核构建时的 `CONFIG_STATIC_USERMODEHELPER_PATH` 改成其它静态路径）。
- **挂载 /sbin 并替换 request-key**：vold 有挂载能力；在 vold 上下文里把自控 ext4（文件带任意标签、DAC 可控——来自 PrivateVolume 前置）挂到 `/sbin`（注意：不是 USB 存储的 MS_NOSUID 挂载，故 `init_exec` 域转换可生效），其中放 `/sbin/request-key`；调用 `request_key()` 后内核以内核上下文执行该文件 → 自动转 init 域 → 攻击者代码在 init 上下文运行。
- **为什么成立**：内核 usermode helper 以 `kernel` 执行上下文（无用户态身份）运行程序，正好命中 `domain_auto_trans(kernel, init_exec, init)`；而 `/sbin` 是否可被 vold 用带攻击者标签的 ext4 覆盖取决于挂载权限与路径使用顺序（内核执行 helper 时按当前 mount namespace 的 /sbin 解析）。

## 触发条件

- 已在 vold 上下文执行代码（前置：zygote→crash_dump→ptrace vold）。
- 能挂载自控 ext4 到 `/sbin`（vold 有 mount 能力；该挂载不带 MS_NOSUID 的域转换抑制）。
- 文件系统上能放 `init_exec` 标签的 `/sbin/request-key`。
- 能调用 `request_key()`（或其它触发 usermode helper 的路径，且 `/sbin/request-key` 未被打补丁前固定使用）。
- 设备未打 2018-09-01 补丁（CVE-2018-9488）。

## 利用步骤

1. 在 vold 上下文中，把自带任意 SELinux 标签/DAC 权限的 ext4 挂载到 `/sbin`（不含 MS_NOSUID 限制）。
2. 在文件中放入 `/sbin/request-key`（ELF/脚本），SELinux 标签设为 `u:object_r:init_exec:s0`（或 init 对应标签）。
3. 触发密钥不存在：调用 `request_key()`。
4. 内核 usermode helper 以 kernel 上下文执行 `/sbin/request-key` → `domain_auto_trans(kernel, init_exec, init)` → 代码在 init 域执行。

## PoC

```text
# SELinux 规则（原文引用）
domain_auto_trans(kernel, init_exec, init)      # private/kernel.te

# 路径（内核硬编码）
/sbin/request-key            # 仅可由 CONFIG_STATIC_USERMODEHELPER_PATH 在内核构建时更改

# 步骤（示意）
mount(<attacker ext4>, "/sbin")        # vold 上下文；/sbin/request-key 标签 u:object_r:init_exec:s0
request_key(...);                      # 内核 usermode helper 执行 /sbin/request-key => init 域
```

说明：原文为 Project Zero OATmeal 研究报告的行为描述；无完整 PoC 代码，本卡按原文整理，未在本机复现。

## 变体与关联

- 关联：[[mobile-android-zygote-cap-sys-admin-pivot-root-crash-dump-vold]]（到达 vold 的前置）、[[mobile-android-init-modprobe-domain-trans-unsigned-kernel-module]]（init 之后的下一步：modprobe 域加载内核模块）、[[mobile-android-privatevolume-dmcrypt-key-prepopulate-ext4]]（任意标签文件的来源）。
- 变体：其它 usermode helper（如 modprobe 路径本身、coredump pipe）也以 kernel 上下文运行，若可控制其路径/文件标签同理可利用。
- 边界：`CONFIG_STATIC_USERMODEHELPER_PATH` 改掉默认 `/sbin/request-key` 时失效；/sbin 无法被替换挂载；init_exec 域转换或 usermode helper 在补丁后被收紧。

## 检测与防御

- 检测：/sbin 出现来自用户文件系统的挂载；/sbin/request-key 文件被替换（哈希/标签异常）；kernel usermode helper 执行异常程序、init 域出现非 init 来源代码。
- 防御：打 Android 2018-09-01 补丁；限制 vold 挂载目标路径/不允许覆盖 /sbin；SELinux 收紧 usermode helper 执行域转换（如去掉 kernel→init 的自动转换或仅允许特定路径）；启用 usermode helper 路径硬化（CONFIG_STATIC_USERMODEHELPER）。
