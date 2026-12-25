---
id: mobile-android-herorat-xamarin-mono-fake-uninstall-disable-icon-yara
title: HeroRAT Android RAT 样本分析：Xamarin/Mono C# 打包（assemblies 目录 TeleSharp.dll、Mono.Android.dll、android.os.dll，Java 层只是壳），安装后演 "Uninstalling..." 假卸载并用 setComponentEnabledSetting(Disabled, DontKillApp) 移除图标后台驻留，32 项权限声明与 30+ 命令功能面，Yara 以 TeleSharp.dll/Mono.Android.dll 加 get_MyManager、set_ChatId 字节串匹配
type: scenario
domain: mobile
path: mobile/android
technique: herorat-android-xamarin-mono-fake-uninstall-icon-disable-yara
tags:
- android
- malware
- rat
- xamarin
- mono
- telesharp
- static-analysis
- yara
- icon-hide
- fake-uninstall
- permissions
- telegram
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1445
  verified_at: '2026-12-20T23:58:14+08:00'
  notes: 已对照原文与 img01/02/05/06/08/09/12 核对；修正 img08 方法名 callnotify、downloadcancel；无 affected_versions；样本为真实在野家族静态分析，不涉及未实证利用链；无比赛名/作者名/真实 IOC
url: /docs/mobile/android/mobile-android-herorat-xamarin-mono-fake-uninstall-disable-icon-yara/
draft: false
kb_aliases:
- HeroRAT
- HeroRAT 样本分析
- HeroRAT Android RAT
- Xamarin Android RAT
- TeleSharp.dll
- android.os.dll
- DontKillApp 隐藏图标
- Uninstalling 假卸载
- HeroRAT Yara
---

## 一句话结论

HeroRAT 是 2018 年被发现的 Android RAT 家族（用 Telegram Bot API 与攻击者通信）：以 Xamarin/Mono 的 C# 开发，APK 的 `assemblies/` 目录下有 TeleSharp.dll、Mono.Android.dll、android.os.dll 等 DLL，Java 层只剩壳、真实逻辑在 DLL 里；安装后先显示 "This application can't run on your device"，再演 "Uninstalling..." 假卸载，并用 `setComponentEnabledSetting(componentName, Disabled, DontKillApp)` 禁用自身入口组件使桌面图标消失，而 RAT 仍以服务模式在后台运行；Manifest 声明 32 项权限（含 REBOOT、WRITE_SECURE_SETTINGS、DELETE_PACKAGES 等系统级权限），功能覆盖短信/通话记录/通讯录/定位/相机/录音/截屏/文件等；三个变种用不同包名、图标和控制器用户名重打包，只差 Manager ID 与 MainToken；原文给出以 `assemblies/TeleSharp.dll` + `assemblies/Mono.Android.dll` + `get_MyManager`/`set_ChatId` 字节串为特征的 Yara 规则。

## 原理

- **家族与传播**：2018 年 6 月被发现；通过第三方应用商店、社交媒体和即时通信应用传播；使用 Telegram API 是 Android RAT 的新趋势（TeleRAT、IRRAT 已先行）。原文认为部分代码来自其他恶意软件，特征与 IRRAT、TeleRAT 不同，部分来自 Xamarin 框架与 TeleSharp 库。
- **三个变种 / 三个付费版本**：同一 RAT，用不同 package 名、图标和僵尸控制器用户名重新打包；三样本唯一的区别是 Manager ID 与 MainToken。img01 是三个版本的功能对比（按钮矩阵：Set Name、Turn Off Phone、Restart Phone、Start/Stop Voice Record、Properties、Smses、Contacts、Volume、Brightness、Uninstall App、Notification、Accounts、Send Sms From This、Location、Installed apps、Play voice、Show Message、File Explorer、Calls、Camera、Screen Shot、Wallpaper、Screen record、Install plugin、Update info、Reset factory 等）。
- **Xamarin/Mono C# 打包**：APK 内 `assemblies/` 目录含 TeleSharp.dll、Mono.Android.dll、android.os.dll、Xamarin.*、System.*、RestSharp.dll 等（img06）；因为用 Xamarin 框架，所有 Java 源码只含代码封装，真实代码都在 android.os.dll 中，反编译 DLL 比看 Java 层更直接。TeleSharp 是 C# 实现 Telegram Bot API 的库（img07：Get Bot information、Read received messages、Send text message、Send/Receive photo/video/audio/document、Inline Bots、ReplyKeyboardMarkup 等）。
- **假卸载 + 隐藏图标保活**：安装后显示 "This application can't run on your device"（img03），随后展示假卸载过程 "Uninstalling..."（img04），图标从桌面消失但 RAT 以服务模式继续运行（img05 代码）：
  - `PackageManager.SetComponentEnabledSetting(componentName, ComponentEnabledState.Disabled, ComponentEnableOption.DontKillApp)`——禁用入口组件（隐藏图标）但不杀进程；
  - `this.MoveTaskToBack(true)`——把任务退到后台；
  - `inf.Values.sharep.GetBoolean("ftr", true)` 控制只演一次：`PutBoolean("ftr", false)` 后按语言给 `string[] { "This Application Can't Run On Your Device", "Uninstalling...", "Uninstall finished" }` 赋值——非英语环境（`!Locale.Default.Language.Equals("en")`）换成波斯语本地化文案。
- **权限面（img02，Manifest 声明 32 项）**：ACCESS_NETWORK_STATE、INTERNET、READ_CONTACTS、READ_EXTERNAL_STORAGE、READ_PHONE_STATE、READ_SMS、RECEIVE_BOOT_COMPLETED、RECEIVE_SMS、RECORD_AUDIO、WRITE_EXTERNAL_STORAGE、GET_ACCOUNTS、CAPTURE_AUDIO_OUTPUT、MANAGE_ACCOUNTS、READ_CALL_LOG、PROCESS_OUTGOING_CALLS、ACCESS_WIFI_STATE、DEVICE_POWER、REBOOT、CAMERA、ACCESS_FINE_LOCATION、ACCESS_COARSE_LOCATION、READ_FRAME_BUFFER、SEND_SMS、READ_PROFILE、WRITE_SECURE_SETTINGS、WRITE_SETTINGS、WRITE_SMS、DELETE_PACKAGES、INSTALL_PACKAGES、WAKE_LOCK、READ_LOGS、READ_SOCIAL_STREAM。注意：REBOOT、WRITE_SECURE_SETTINGS、DELETE_PACKAGES、INSTALL_PACKAGES、READ_FRAME_BUFFER、CAPTURE_AUDIO_OUTPUT、WRITE_SMS 等属系统/签名级权限，普通安装无法授予，原文未给出这些权限的实际获取方式（仅 Manifest 声明）。
- **功能/命令面（img08 方法列表）**：这些方法均返回 `SendMessageParams` / `List<InlineKeyboardButton>` / `InlineKeyboardMarkup`——命令处理与 Telegram 消息/内联键盘耦合：AreYouSure、callnotify、Calls、Camera、contacts、downloadcancel、FileDialog、filesandfolders、FolderDialog、in、inlinekeyboard…（多个 InlineKeyboardMarkup 重载）、list、listinlinekeyboard、Location、lockme、Locset、modifys、NewCall、NewLocation、NewSms、notify、OkCancel、Private、prop、Sendwific、setpath、showOkwrite、Smses、smsnotify、turnOffOn、usecamera。
- **C2**：Telegram Bot API，`MainToken` 硬编码 + sender ID == Manager ChatId 白名单（详见关联卡）。
- **Yara 特征**（原文规则去掉 author/meta）：`assemblies/TeleSharp.dll`、`assemblies/Mono.Android.dll` 两个字符串，加上 `Id\0get_MyManager`（`49 64 00 67 65 74 5F 4D 79 4D 61 6E 61 67 65 72`）或 `ReplyMessId\0set_ChatId`（`52 65 70 6C 79 4D 65 73 73 49 64 00 73 65 74 5F 43 68 61 74 49 64`）字节串。

## 触发条件

- Android 设备安装该 APK 并授予权限（经第三方应用商店、社交媒体、IM 分发）；
- 首次运行才触发假卸载与图标禁用（`ftr` 标记只执行一次，之后不再显示）；
- 需要网络访问 `api.telegram.org`（Telegram Bot API C2）；
- `DontKillApp` 选项让禁用组件时进程不被杀，服务继续在后台运行。

## 利用步骤

1. 用 Xamarin/Mono C# 编写 RAT，`assemblies/` 目录带 TeleSharp.dll、Mono.Android.dll、android.os.dll 等；按变种改 package 名、图标、控制器用户名（三变种只差 Manager ID 与 MainToken）。
2. 安装打开：显示 "This application can't run on your device"；`ftr` 为真时依次显示 "Uninstalling..." → "Uninstall finished"（非英语环境换波斯语文案），`setComponentEnabledSetting(Disabled, DontKillApp)` + `MoveTaskToBack(true)` → 桌面图标消失、服务继续运行。
3. 申请 Manifest 里的 32 项权限。
4. 以 Telegram Bot API 为 C2：`MainToken` 硬编码，sender ID 与 Manager ChatId 比对后才执行命令（见 `mobile-android-telegram-bot-api-c2-manager-chatid-sender-auth`）。
5. 通过 bot 下发命令，调用 img08 列出的功能方法：读短信/通话记录/通讯录、定位、相机、录音、截屏、文件浏览下载、开关机重启、锁屏、发短信、显示消息等。

## PoC

无 PoC（原文为样本分析，未给出可执行代码或样本）。Yara 规则见「检测与防御」。

## 变体与关联

- 同族 C2 鉴权卡：`mobile-android-telegram-bot-api-c2-manager-chatid-sender-auth`。
- 既有隐藏图标/驻留卡：`mobile-android-sms-interceptor-device-admin-hide-observer-sms-command`（DeviceAdmin 抗卸载 + `setComponentEnabledSetting(2,1)` 隐藏图标 + 短信拦截）、`mobile-android-triout-spyware-repackaged-php-endpoint-c2-profile`（同技巧为死代码）；本卡是 HeroRAT 家族的 Xamarin/Mono 打包 + 假卸载文案 + DontKillApp 组合，且以 Telegram Bot API 为 C2。
- 既有 Android RAT 家族卡（对照）：`mobile-android-ahmyth-rat-static-command-map`（Socket.IO 开源 RAT）、`mobile-android-droidjack-sandrorat-controller-module-command-map`、`mobile-android-androrat-karma9874-config-jobscheduler-forensics`。
- 既有 Telegram bot token 卡：`hardcoded-telegram-bot-token-exfil-channel-hijack`（外传通道反制）。
- 同趋势家族：TeleRAT、IRRAT（原文提及，先于 HeroRAT 使用 Telegram API）。

## 检测与防御

- **Yara（原文规则，仅保留 strings/condition）**：
  ```
  rule HeroRAT {
    strings:
      $a = "assemblies/TeleSharp.dll"
      $b = "assemblies/Mono.Android.dll"
      $c = {49 64 00 67 65 74 5F 4D 79 4D 61 6E 61 67 65 72}            // "Id\0get_MyManager"
      $d = {52 65 70 6C 79 4D 65 73 73 49 64 00 73 65 74 5F 43 68 61 74 49 64}  // "ReplyMessId\0set_ChatId"
    condition:
      $a and $b and ($c or $d)
  }
  ```
- **静态特征**：APK 内 `assemblies/` 目录与 DLL（TeleSharp.dll、Mono.Android.dll、android.os.dll、Xamarin.*）；`MainToken`、`SendMessageParams`、`get_MyManager`、`set_ChatId`；"Uninstalling..."、"Uninstall finished"、"This Application Can't Run On Your Device" 文案（含波斯语变体）。
- **行为/权限**：Manifest 同时声明 READ_SMS/SEND_SMS/READ_CALL_LOG/RECEIVE_BOOT_COMPLETED/REBOOT/WRITE_SECURE_SETTINGS/DELETE_PACKAGES/INSTALL_PACKAGES 等 32 项，远超普通应用；运行后调 `setComponentEnabledSetting` 禁用自身入口组件、`MoveTaskToBack(true)`。
- **设备排查**：已安装应用在桌面/launcher 无图标但仍有运行中服务（检查包列表与 launcher Activity 状态）；监控 `setComponentEnabledSetting` 禁用自身组件的行为。
- **网络**：对 `api.telegram.org` 的 bot API 调用（`/bot<token>/getMe`、`getUpdates`、`sendMessage`）。
- **防御**：限制侧载渠道安装；对高危权限组合告警；对 `assemblies/` 内 C# DLL 的 Android 包启用静态扫描。
