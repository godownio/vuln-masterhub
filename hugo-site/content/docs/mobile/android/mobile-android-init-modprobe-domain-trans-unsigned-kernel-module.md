---
id: mobile-android-init-modprobe-domain-trans-unsigned-kernel-module
title: init 域 → modprobe 域 → 内核代码执行：domain_trans(init, toolbox_exec, modprobe) 允许执行带标签文件转入 modprobe，modprobe 持 CAP_SYS_MODULE 且 Android 未开 CONFIG_MODULE_SIG，可加载未签名恶意内核模块（CVE-2018-9488 链终点）
type: scenario
domain: mobile
path: mobile/android
technique: init-modprobe-domain-trans-unsigned-kernel-module
tags:
- android
- selinux
- modprobe
- kernel-module
- unsigned-module
- init
- privesc
- cve-2018-9488
cve:
- CVE-2018-9488
severity: high
confidence: high
status: verified
affected_versions: CVE-2018-9488（2018-09-01 补丁级别修复；原文 Pixel 2 实测；walleye 内核 CONFIG_MODULE_SIG 未设置）
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1425
  verified_at: '2026-12-20T13:21:58+08:00'
  notes: '已对照原文核对：domain_trans(init, toolbox_exec, modprobe) 与 vendor_modprobe、modprobe sys_module/module_load 策略、walleye 内核 # CONFIG_MODULE_SIG is not set、Android 不要求模块签名均与原文一致；affected_versions 已按原文明确表述校正为 CVE-2018-9488 于 2018-09-01 补丁级别修复；PoC 为示意未在本机执行'
url: /docs/mobile/android/mobile-android-init-modprobe-domain-trans-unsigned-kernel-module/
draft: false
kb_aliases:
- init 到 modprobe 域转换
- Android 加载未签名内核模块
- CONFIG_MODULE_SIG 未启用
- modprobe sys_module module_load
- Android init 域内核代码执行
- vendor_modprobe 域
---

## 一句话结论

在 init 上下文中，可以显式请求域转换后执行适当标记的文件转入 `modprobe`/`vendor_modprobe` 域：`domain_trans(init, { rootfs toolbox_exec }, modprobe)` 与 `domain_trans(init, vendor_toolbox_exec, vendor_modprobe)`；而 modprobe 域被授予 `sys_module` 能力并可对 `system_file` 做 `module_load`（vendor_modprobe 对 `vendor_file` 同理），加上 Android 当时未启用内核模块签名（`# CONFIG_MODULE_SIG is not set`），于是执行带 `toolbox_exec` 标签的文件进入 modprobe 域后加载恶意内核模块 → 内核代码执行。

## 原理

- **init → modprobe 的显式转换**：与 `domain_auto_trans`（exec 即自动转换）不同，这里是 `domain_trans()`，允许在 exec 上转换——需要在 init 上下文执行被标记为 `toolbox_exec`（rootfs）或 `vendor_toolbox_exec` 的文件来请求进入 modprobe 域。
- **modprobe 域的能力**（原文引用策略）：
  ```
  allow modprobe self:capability sys_module;
  allow modprobe { system_file }:system module_load;
  allow vendor_modprobe self:capability sys_module;
  allow vendor_modprobe { vendor_file }:system module_load;
  ```
- **内核未强制模块签名**：原文 `zcat /proc/config.gz | grep MODULE` 显示 `CONFIG_MODULES=y`、`CONFIG_MODULE_UNLOAD=y`、`CONFIG_MODULE_FORCE_UNLOAD=y`，但 `# CONFIG_MODULE_SIG is not set` —— 因此可以在 modprobe 上下文把带合适标签的恶意 `.ko` 加载进内核（init_module/finit_module）。
- **为什么成立**：SELinux 认为 modprobe 域可以 load_module（它本来就是加载内核模块的域），但未限制模块来源/签名；内核未启用签名验证 → 任意（攻击者构造的）模块都能装载 → 内核代码执行，攻击链到顶（内核内存中的解密密钥/全盘数据都可控）。
- 到这里整条链依次跨越：blkid_untrusted→vold（弱边界，CVE-2018-9445）与 zygote→TCB（CVE-2018-9488，借 CAP_SYS_ADMIN 与 crash_dump ptrace 到 vold，再经 init/modprobe 到内核）。

## 触发条件

- 已在 init 上下文执行代码（前置：vold→/sbin/request-key usermode helper）。
- init 域对 `toolbox_exec`/`vendor_toolbox_exec` 的 `domain_trans` 未被收紧；modprobe 域 `sys_module`/`module_load` 允许。
- 内核 `CONFIG_MODULE_SIG` 未启用（原文 walleye 内核即如此），模块可加载。
- 能把自己的 `.ko` 放到带 `system_file`/`vendor_file` 标签的位置（前置：自控 ext4 任意标签）。

## 利用步骤

1. 在 init 上下文执行一个带 `u:object_r:toolbox_exec:s0`（或 vendor_toolbox_exec）标签的攻击者文件/命令（或令 init 触发 modprobe）。
2. 通过 `domain_trans(init, toolbox_exec, modprobe)` 进入 modprobe 域。
3. 在 modprobe 域中加载恶意内核模块 `.ko`（带 `system_file`/`vendor_file` 标签）：`init_module()`/`finit_module()`；内核未验签（CONFIG_MODULE_SIG 未设置）→ 模块加载成功。
4. 内核模块代码在内核态运行 → 完全控制设备（读原始块设备/内存密钥/用户数据）。

## PoC

```text
# 内核配置（原文 walleye）
CONFIG_MODULES=y
CONFIG_MODULE_UNLOAD=y
CONFIG_MODULE_FORCE_UNLOAD=y
# CONFIG_MODULE_SIG is not set

# SELinux（原文引用）
domain_trans(init, { rootfs toolbox_exec }, modprobe)
domain_trans(init, vendor_toolbox_exec, vendor_modprobe)
allow modprobe self:capability sys_module;
allow modprobe { system_file }:system module_load;
allow vendor_modprobe self:capability sys_module;
allow vendor_modprobe { vendor_file }:system module_load;

# 步骤：init 域执行 toolbox_exec 标记文件 -> modprobe 域 -> init_module(恶意 .ko) -> 内核代码执行
```

说明：原文为 Project Zero OATmeal 研究报告的行为描述；无完整 PoC，本卡按原文整理，未在本机复现。

## 变体与关联

- 关联：[[mobile-android-vold-sbin-request-key-usermode-helper-init]]（到 init 上下文的前置）、[[mobile-android-zygote-cap-sys-admin-pivot-root-crash-dump-vold]]、[[mobile-android-zygote-boot-oat-dalvik-cache-injection]]、[[mobile-android-privatevolume-dmcrypt-key-prepopulate-ext4]]。
- 变体：其它可加载模块的接口（如 vendor_modprobe、ueventd 触发的 modprobe 别名）同理；启用 `CONFIG_MODULE_SIG`/模块签名强制后此步失灵。
- 边界：内核开启 CONFIG_MODULE_SIG（强制签名）或 SELinux 收紧 modprobe 的 module_load/sys_module 时失效；无 init 上下文时不可达。

## 检测与防御

- 检测：init 域执行 toolbox_exec 文件后出现 modprobe 域进程加载非系统 .ko；内核模块列表出现未知模块；CONFIG_MODULE_SIG 未开的内核应视为高风险。
- 防御：打 Android 2018-09-01 补丁；内核启用 CONFIG_MODULE_SIG 强制签名；SELinux 收紧 domain_trans(init→modprobe) 与 modprobe 的 module_load 来源；限制 usermode helper/挂载。
