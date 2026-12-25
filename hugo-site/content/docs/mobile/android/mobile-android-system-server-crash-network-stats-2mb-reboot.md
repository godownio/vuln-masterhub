---
id: mobile-android-system-server-crash-network-stats-2mb-reboot
title: 锁屏状态下逼 Android system_server 崩溃以重启用户空间：NetworkStats 无法写盘且自上次成功写盘起流量≥2MiB（mPersistThresholdBytes）即抛致命异常；锁屏连 WiFi（Android 9 前）或 USB 以太网发 ≥2MiB ping 触发，重启后 zygote 注入生效而解密密钥仍在内存
type: scenario
domain: mobile
path: mobile/android
technique: network-stats-2mb-threshold-system-server-crash
tags:
- android
- system-server
- crash
- network-stats
- lock-screen
- reboot
- physical-access
- usb-ethernet
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1425
  verified_at: '2026-12-20T13:21:50+08:00'
  notes: 已对照原文核对：NetworkStats 无法写盘且自上次成功写盘起流量 ≥2MiB（mPersistThresholdBytes）抛致命异常、锁屏 Android 9 前可下拉连 WiFi（WPA 不可）或 USB 以太网自动联网、等待周期回写或改接口状态触发、崩溃后用户空间重启显示启动动画/解锁提示且解密密钥仍在内存（ADB ls /sdcard 验证）均与原文一致；本卡是整条利用链的重启触发器而非最终 DoS；PoC 为示意未在本机执行
url: /docs/mobile/android/mobile-android-system-server-crash-network-stats-2mb-reboot/
draft: false
kb_aliases:
- Android 网络统计 2MiB 致命异常
- mPersistThresholdBytes 崩溃
- 锁屏逼 system_server 崩溃
- 用户空间重启保留解密密钥
- Android 锁屏重启注入 zygote
- USB 以太网 + 2MiB ping 触发崩溃
---

## 一句话结论

Android 的网络统计（NetworkStats）有安全检查：若统计代码无法写盘、且自上次成功写盘以来观测到的网络流量 ≥ 2MiB（`mPersistThresholdBytes`），就抛致命异常使 system_server 崩溃。攻击者用自己写坏的 /data 挂载制造“统计写盘失败”，并在锁屏下连上网络（Android 9 之前可从锁屏下拉连 WiFi，或插 USB 以太网适配器自动连网），发 ≥ 2MiB 的 ping，再等周期回写或改网络接口状态触发统计回写——system_server 崩溃后 Android 重启大部分用户空间（含 zygote），而屏幕只显示启动动画/锁屏“解锁所有功能和数据”提示，解密密钥仍在内存中、用户数据仍可访问；此时预置的 zygote 注入（boot.oat）生效。

## 原理

- **为什么必须重启**：boot.oat 的注入（见关联卡）只在 zygote 启动时 dlopen 生效，而攻击发生时 zygote 已运行。
- **崩溃原语（原文发现的“不愉快”办法）**：Android 网络统计带宽利用代码有一个安全检查——如果网络跟踪利用代码无法写入磁盘，并且自上次成功写入以来已观察到 ≥ 2MiB（`mPersistThresholdBytes`）的网络流量，则抛出致命异常。原文用“在 /data 上挂自己的文件系统（很粗糙，会导致各种崩溃，但系统有错误处理能撑住）”使写统计失败，从而实现可控崩溃。
- **锁屏下的网络入口**：原文列两种——
  - WiFi：Android 9 之前，即使设备被锁定也能从屏幕顶部下拉、点 WiFi 下拉菜单连接新网络（受 WPA 保护的连不上，但攻击者可开自己的开放 WiFi；很多设备还会自动连接特定 SSID）；
  - 以太网：Android 支持 USB 以太网适配器并自动连接（原文认为以太网更适合做稳定、用户无感的利用）。
- **流量与触发**：建立连接后向设备发 ≥ 2MiB 的 ping 产生流量；然后通过等待周期性回写或改变网络接口状态触发统计信息回写 → 满足“无法写盘 + 2MiB” → 致命异常 → system_server 崩溃。
- **重启后为何数据仍可读**：设备已启动并解锁过一次（“解锁所有功能和数据”），解密内核内存中文件的密钥仍在，加密文件系统区域/分区仍可访问——崩溃触发的用户空间重启只显示启动动画、回到带“解锁所有功能和数据”提示的锁屏，但不影响密钥（可 ADB `ls /sdcard` 验证）。
- **为什么成立**：崩溃作为“重启 zygote”的触发器被攻击者利用；锁屏下可联网（旧版 Android / USB 以太网）给了注入流量的入口，而 system_server 的自保护重启逻辑在崩溃时不重新要求凭据。

## 触发条件

- 设备处于“已启动并解锁过一次”的状态（有内存中的解密密钥），且当前锁屏。
- /data 已被攻击者用自控文件系统替换/破坏（前置链），使网络统计写盘失败。
- 锁屏下可建立网络：Android 9 之前的锁屏 WiFi 连接，或 USB 以太网适配器自动联网（以太网不依赖 Android 版本中的锁屏 WiFi 限制，但受设备支持）。
- 攻击者能向设备发流量（同网段/直连）达到 2MiB 阈值，并能触发统计回写（等待或改接口状态）。
- 未打 2018-09-01 补丁（CVE-2018-9488 修复的链中的一环）。

## 利用步骤

1. 用自控文件系统挂到 /data（前置：vold 路径穿越 + PrivateVolume），使网络统计周期写盘失败，并预置恶意 boot.oat（见关联卡）。
2. 锁屏下建立网络：插 USB 以太网适配器（自动连接）或引导用户/下拉连 WiFi（Android 9 前）。
3. 向设备发送 ≥ 2MiB 的 ping 流量。
4. 等待统计周期回写（或改变接口状态）→ 触发致命异常 → system_server 崩溃。
5. Android 重启用户空间（含 zygote）；zygote 启动加载恶意 boot.oat → 注入代码运行；此时解密密钥仍在内存，数据可访问。

## PoC

```text
# 触发条件（原文描述，非完整可直接运行脚本）
1) /data = 攻击者文件系统（网络统计写盘失败）
2) 锁屏联网：USB 以太网适配器自动连接，或 Android 9 前锁屏下拉连开放 WiFi
3) ping 流量 >= 2 MiB（mPersistThresholdBytes）
4) 触发统计回写：等待定期回写或改变网络接口状态
5) -> 网络统计致命异常 -> system_server 崩溃 -> 用户空间重启（zygote 重载 boot.oat）
```

说明：原文为 Project Zero OATmeal 研究报告中的步骤描述；具体 ping 流量构造/接口状态操作原文未给脚本；未在本机复现。

## 变体与关联

- 关联：[[mobile-android-zygote-boot-oat-dalvik-cache-injection]]（重启后生效的注入）、[[mobile-android-privatevolume-dmcrypt-key-prepopulate-ext4]]（写坏/替换 /data 的前置）、[[mobile-android-zygote-cap-sys-admin-pivot-root-crash-dump-vold]]（注入 zygote 后的下一步）。
- 变体：除网络统计阈值外，任何“关键系统组件崩溃后 Android 自动重启用户空间且不重新要求解锁”的行为都可能被用作重启触发器。
- 边界：Android 9+ 锁屏不能从屏幕连 WiFi（但 USB 以太网仍可能）；若不支持 USB 以太网且无法连 WiFi 则无流量入口；/data 无法破坏到写盘失败时阈值不触发。

## 检测与防御

- 检测：锁屏下出现新的 WiFi/以太网连接与突发大流量（≥2MiB ping）；system_server 异常崩溃与 zygote 重启日志；“解锁所有功能和数据”提示反复出现但无解锁动作。
- 防御：打 Android 2018-09 补丁；锁屏禁止新增网络连接（Android 9 起已限制）；USB 以太网适配器在锁屏时禁止自动联网；关键进程崩溃后重启要求重新认证；对物理接触威胁做告警。
