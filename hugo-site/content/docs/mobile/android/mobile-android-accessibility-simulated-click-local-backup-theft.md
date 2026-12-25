---
id: mobile-android-accessibility-simulated-click-local-backup-theft
title: Android 无障碍模拟点击驱动手机厂商本地备份：检测 sdcard 未加密备份目录、空闲/传感器规避感知、静默完成备份后从外置存储读取全机数据（Wi-Fi 密码、通讯录、短信、应用数据）
type: scenario
domain: mobile
path: mobile/android
technique: android-accessibility-simulated-click-local-backup-exfil
tags:
- android
- accessibility-service
- simulated-click
- local-backup
- sdcard
- data-theft
- sandbox-bypass
- app-lock-bypass
- mobile
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1488
  verified_at: '2026-12-21T22:41:30+08:00'
  notes: 已对照原文及 demo 截图核对备份目录、无障碍模拟点击流程、传感器规避与 demo 输出（ssid/psk）；厂商与品牌名已匿名化；原文未给受影响版本，未设 affected_versions；dedup 仅 self 命中与 related 候选，非同链。
url: /docs/mobile/android/mobile-android-accessibility-simulated-click-local-backup-theft/
draft: false
kb_aliases:
- 无障碍驱动本地备份窃取
- 模拟点击自动备份
- sdcard 未加密备份窃取
- Accessibility 绕过应用锁
- 手机本地备份数据窃取
---

## 一句话结论

手机厂商自带的本地备份功能会把通讯录、短信/通话记录、日历/备忘录、WLAN 密码、应用及数据等以"无加密备份"写到外置存储。恶意 App（或临时拿到手机的人）先检查 sdcard 上的备份目录（未加密目录 `backupFiles`，另有加密目录 `backupFiles1`），再用 AccessibilityService 模拟点击驱动系统备份界面完成"无加密本地备份"，备份开始后切到后台，最后直接读 sdcard 上的备份文件——从而绕过应用沙箱与部分应用锁拿到全机数据（原文 demo 直接读出 Wi-Fi 密码与聊天记录）。

## 原理

- **厂商本地备份的范围与落地**：原文某品牌手机本地备份可备份通讯录、多媒体、相机照片/视频/录音、应用及数据、系统数据（短信、通话记录、日历日程、备忘录、闹钟、WLAN 密码、浏览器数据等），写入 sdcard 备份目录（`/sdcard/<厂商>Backup/backupFiles` 为无加密备份，`backupFiles1` 为加密备份）；无加密备份可被持有外置存储读权限的应用直接读取。
- **为什么能绕沙箱/应用锁**：App 沙箱禁止第三方读 `/data/data/<其他应用>`，但系统备份功能有权限把应用数据导出到外置存储；备份 UI 没有防自动化，AccessibilityService 能模拟点击完成；对有应用锁/设备锁的 App（如聊天应用），拿到备份就给了物理接触者离线读取通道，全程不需要 root。
- **无障碍权限的获得**：用户必须手动开启"监测您的操作 / 检索窗口内容"；原文认为从"互粉 / 自动抢红包 / 免 root 安装"等需求看门槛不高；也可利用 overlay 攻击（CVE-2017-0752）或"Wi-Fi 密码查看器"之类伪装工具诱导开启。
- **降低感知**：先检测设备空闲、屏幕状态，并采集陀螺仪/加速度传感器判断用户是否静止，再开始模拟点击；备份启动后把 App 切到后台减少暴露。
- **原文 demo**：demo App 页面有「开启辅助功能 / 查看 WIFI 密码 / 开始自动备份 / 查看聊天记录」四个入口；"查看 WIFI 密码"直接输出 `ssid="..." | psk = ...`；聊天记录 demo 读出了消息内容（见关联卡）。
- **两种攻击者**：恶意应用（窃取机主隐私；无设备锁校验的 App 甚至可直接用备份数据登录）；接触手机的人（绕过应用锁/沙箱查看数据，例如用公司 Wi-Fi 密码进内网）。

## 触发条件

- 手机厂商本地备份支持且默认允许"无加密备份"写外置存储（无需 root）；
- 攻击者能开启目标设备无障碍权限（用户手动 / 诱导 / overlay 类漏洞）；
- 备份目录可被第三方读取（旧版 Android 外置存储读权限，或攻击者本身有读权限）；
- 目标数据（应用及数据、系统数据）在厂商本地备份范围内。

## 利用步骤

1. 检查 `/sdcard/<厂商>Backup/backupFiles` 是否已有可用的历史未加密备份（加密备份在 `backupFiles1`）。
2. 引导用户开启无障碍服务（或利用 overlay 漏洞 CVE-2017-0752 / 伪装工具诱导）。
3. 检测设备空闲、屏幕状态，读取陀螺仪/加速度传感器，选用户不操作/静止的时机。
4. 用 AccessibilityService 模拟点击：进入系统"本地备份"→ 选择"无加密"→ 勾选全部数据 → 开始备份；开始后把 App 切到后台。
5. 备份完成后从 sdcard 读取备份文件；原文 demo 直接读出 Wi-Fi 密码（ssid/psk）。
6. 如需读取聊天记录：按备份库的 `file_index` 重组目标 DB 并解密（见 [[mobile-android-chat-db-md5-imei-uin-reassemble-decrypt]]）。

## PoC

```text
# 流程（原文 demo 语义）
1) ls /sdcard/<厂商>Backup/backupFiles      # 有历史无加密备份可直接用
2) 开启无障碍 → 模拟点击 [本地备份] → [无加密] → [全选] → [开始]
3) 切后台等待备份完成
4) 读取 /sdcard/<厂商>Backup/backupFiles 下文件：
   - WLAN 配置 → ssid / psk（demo 输出 ssid="<..>" | psk="<..>"）
   - 应用数据备份 → 按 file_index 重组 + 解密
```

原文未给 demo App 源码，仅给 demo 界面与输出截图。

## 变体与关联

- 关联：[[mobile-android-accessibility-clickjacking-deeplink-auto-operation]]（同一无障碍模拟点击原语的第一种用法）；[[mobile-android-chat-db-md5-imei-uin-reassemble-decrypt]]（如何从本卡备份重组解密聊天库）；[[mobile-android-allowbackup-adb-backup-restore-account-takeover]]（allowBackup + adb backup，需调试授权，属另一入口）。
- 变体：优先利用历史未加密备份；用 overlay 攻击（CVE-2017-0752）获取无障碍权限；备份 UI 支持"全选"时可直接用模拟点击无人值守完成。
- 边界：厂商强制加密/禁用本地无加密备份、备份目录为应用私有、Android 10+ 分区存储限制外置读、禁止或审核无障碍服务时失效。

## 检测与防御

- 检测：应用读取 `/sdcard/<厂商>Backup` 目录；无障碍服务列表出现陌生 App；系统备份界面在无触屏输入时被自动操作（Accessibility 事件）；外置存储突然出现完整应用数据备份包。
- 防御：本地备份默认加密或仅写应用私有目录；收紧外置存储访问（Scoped Storage）；敏感应用数据禁止进入无加密备份；系统层对无障碍自动化加监控/提示；引导用户清理历史无加密备份；敏感 App 启动时自检无障碍服务并二次确认。
