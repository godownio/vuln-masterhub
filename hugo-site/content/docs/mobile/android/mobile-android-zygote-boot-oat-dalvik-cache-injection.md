---
id: mobile-android-zygote-boot-oat-dalvik-cache-injection
title: Android 64 位 zygote 启动期 boot.oat 注入：把 /data/dalvik-cache/arm64/system@framework@boot.oat 换成恶意 ELF（__attribute__((constructor))），boot.art/boot.vdex 改为指向 /system 原件的符号链接绕过一致性检查，zygote 启动 dlopen 即执行
type: scenario
domain: mobile
path: mobile/android
technique: zygote-boot-oat-dalvik-cache-constructor-injection
tags:
- android
- zygote
- oat
- dalvik-cache
- injection
- selinux
- persistence
- physical-access
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1425
  verified_at: '2026-12-20T13:21:47+08:00'
  notes: 已对照原文核对：64 位 zygote 启动 dlopen /data/dalvik-cache/arm64/system@framework@boot.oat、art/vdex 改指 /system 符号链接绕过一致性检查、合法 oat SELinux 上下文、__attribute__((constructor)) 执行、仅在 zygote 启动时生效均与原文一致；原文未给 boot.oat 构造细节，PoC 为示意未在本机执行
url: /docs/mobile/android/mobile-android-zygote-boot-oat-dalvik-cache-injection/
draft: false
kb_aliases:
- zygote boot.oat 注入
- dalvik-cache boot.oat 构造器
- system@framework@boot.oat 替换
- zygote 启动代码执行
- Android OAT 文件劫持
- boot.art boot.vdex 符号链接
---

## 一句话结论

64 位 zygote 在系统启动时从 `/data/dalvik-cache/arm64/system@framework@boot*.{art,oat,vdex}` 加载代码；其中 `boot.oat` 是会被 `dlopen()` 加载的 ELF 库。攻击者在已可控的 `/data` 上把 `system@framework@boot.oat` 替换成自己的恶意 ELF（使用合法 oat 文件的 SELinux 上下文），同时把 `system@framework@boot.art` 与 `system@framework@boot.vdex` 改成指向 `/system` 原件的符号链接（无需知道 Android 版本即可绕过一致性检查）——系统重启时 zygote `dlopen` 该 `boot.oat`，ELF 里带 `__attribute__((constructor))` 的函数立即在 zygote 进程（UID 0）中执行。

## 原理

- **zygote 的启动加载**：zygote 以 UID 0 运行、可任意切换 UID 并做动态 SELinux 域转换到 system_server/应用域，等于可访问设备上几乎所有用户数据。64 位 zygote 启动时 dlopen `/data/dalvik-cache/arm64/system@framework@boot.oat`（及其 art/vdex 等）。
- **哪些文件在 /data、哪些是符号链接**：通常 `boot.oat`（含 `dlopen()` 加载的 ELF 库）与 `boot.vdex` 是不可变/系统分区文件的符号链接，只有 `.art` 实际存放在 /data。攻击者拥有带任意 SELinux 标签的自控 ext4（见 PrivateVolume 卡）后，可以把 `boot.art`、`boot.vdex` 换成指向 `/system` 原件的符号链接（不依赖具体 Android 版本对应的一致性检查），同时把 `boot.oat` 放成自己构造的 ELF，并给它合法的 oat 文件 SELinux 上下文（`system@framework@boot.oat` 本来的标签）。
- **constructor 执行**：ELF 中放一个 `__attribute__((constructor))` 函数即可在 `dlopen()` 成功后立刻执行——zygote 启动即运行攻击者代码，之后可任意切换 UID/域。
- **为何需要重启才生效**：攻击发生时 zygote 已在运行，`boot.oat` 只在 zygote 启动时加载；因此必须让 zygote 重启（后续用 system_server 崩溃触发用户空间重启，见关联卡），且锁屏状态下重启后解密密钥仍在内存里（设备处于“已启动解锁”状态）。
- **为什么成立**：zygote 信任 `/data/dalvik-cache` 下的 boot.oat（其 SELinux 标签与完整性保护被攻击者可控的 ext4 标签机制绕开），把“系统镜像一致性”建立在一个攻击者可写的分区上。

## 触发条件

- 已能在 `/data` 上放置任意 DAC 权限与 SELinux 标签的文件（前置：vold 挂载穿越 + PrivateVolume 卡）。
- 设备为 64 位系统（arm64 zygote，加载 `/data/dalvik-cache/arm64/...`）。
- 能触发 zygote 重新启动（例如 system_server 崩溃后 Android 重启用户空间；见关联卡）。
- 未打相应补丁（CVE-2018-9488 于 2018-09-01 补丁级别修复；原文 Pixel 2 实测）。

## 利用步骤

1. 在自控 ext4（挂在 /data）上构造 `system@framework@boot.oat`：一个 ELF（可 dlopen 的库），内含 `__attribute__((constructor))` 函数；SELinux 标签设为合法 oat 文件的上下文。
2. 把 `system@framework@boot.art`、`system@framework@boot.vdex` 替换为指向 `/system` 原件的符号链接。
3. 触发 zygote 重启（原文：让 system_server 崩溃——见关联卡；崩溃后屏幕出现启动动画/“解锁所有功能和数据”，但解密密钥仍在内存中，ADB `ls /sdcard` 可验证数据可访问）。
4. 用户空间重启时 64 位 zygote 从 `/data/dalvik-cache/arm64/` `dlopen` 恶意 `boot.oat` → constructor 在 zygote 中执行任意代码（UID 0，可切换 UID/域，访问用户数据）。

## PoC

```c
// 恶意 boot.oat（实为 ELF 共享库）最小构造示意
__attribute__((constructor))
static void init_in_zygote(void) {
    // 在 zygote（UID 0）中运行：后续做域转换/注入/读取 /data 用户数据
}
```

```text
# 文件布局（/data/dalvik-cache/arm64/，示意）
system@framework@boot.oat    -> 攻击者 ELF（标签=原 oat 的 SELinux 上下文）
system@framework@boot.art    -> symlink 到 /system/.../system@framework@boot.art
system@framework@boot.vdex   -> symlink 到 /system/.../system@framework@boot.vdex

# 触发：system_server 崩溃 → 用户空间重启（含 zygote）→ dlopen(boot.oat) → constructor
```

说明：原文为 Project Zero OATmeal 研究报告的描述；未给出 boot.oat 构造细节，本卡按原文整理，未在本机复现。

## 变体与关联

- 关联：[[mobile-android-privatevolume-dmcrypt-key-prepopulate-ext4]]（得到任意标签文件的来源）、[[mobile-android-system-server-crash-network-stats-2mb-reboot]]（触发 zygote 重启/锁屏下保持密钥）、[[mobile-android-zygote-cap-sys-admin-pivot-root-crash-dump-vold]]（zygote 内后续提权）、[[mobile-android-zygote-ptrace-dlopen-injection]]（运行时 ptrace 注入 zygote 的另一条路）。
- 变体：任何在启动期被 zygote/system_server `dlopen` 的 /data 下文件（vdex/oat/资源）都可能有同类问题；把 art/vdex 改符号链接是“绕过版本一致性检查”的通用小技巧。
- 边界：只对 64 位系统/arm64 路径有效（原文）；boot.oat 必须通过 dlopen 的 ELF 校验；未重启前不生效；打 2018-09-01 补丁后该链被修复。

## 检测与防御

- 检测：`/data/dalvik-cache/arm64/system@framework@boot.oat` 不再是预期 ELF/校验和不符；`boot.art`/`boot.vdex` 变成符号链接；zygote 启动时加载了异常自定义库；重启后出现异常行为。
- 防御：打 Android 2018-09-01 安全补丁；zygote 对 boot.oat 做完整性/签名校验；禁止用户区 SELinux 标签任意设置（PrivateVolume 限制）；锁屏下不挂 U 盘。
