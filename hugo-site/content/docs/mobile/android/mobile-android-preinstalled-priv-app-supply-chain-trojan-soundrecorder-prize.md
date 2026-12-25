---
id: mobile-android-preinstalled-priv-app-supply-chain-trojan-soundrecorder-prize
title: Android 供应链妥协：低价机固件 /system/priv-app 预装合法应用被注入恶意模块（SoundRecorder.apk + com.android.prize），以系统权限 BOOT_COMPLETED 自启、收集设备与位置信息、隐藏收发短信并接受 HTTP C2 指令
type: scenario
domain: mobile
path: mobile/android
technique: android-preinstalled-privileged-app-supply-chain-trojan
tags:
- android
- malware
- supply-chain
- preinstalled
- priv-app
- system-app
- privacy-leak
- sms
- c2
- firmware
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1419
  verified_at: '2026-12-20T10:53:42+08:00'
  notes: 已对照原文核对：uleFone S8 Pro 固件 /system/priv-app/SoundRecorder.apk 注入 com.android.prize 模块、BOOT_COMPLETED→ClickSimStateService 采集并 POST dt.szprize.cn/mbinfo.php、AutoSendSmsService 随机硬编码号码发设备信息并删五处记录、HTTP 后门四类指令、com.android.support.Receiver 伪装与字符串加密、C2 四 URL、空间不足清缓存随机卸载跳白名单、固件托管公共云盘风险均与原文一致；原文图片为外链未落地（0 张本地图），核对依据正文。未实际复现。
url: /docs/mobile/android/mobile-android-preinstalled-priv-app-supply-chain-trojan-soundrecorder-prize/
draft: false
kb_aliases:
- 预装 SoundRecorder 木马
- com.android.prize 模块
- /system/priv-app 预装恶意应用
- 低价手机供应链妥协
- 固件预装木马
- uleFone S8 Pro SoundRecorder.apk
---

## 一句话结论

低价 Android 手机（uleFone S8 Pro）的固件镜像在 `/system/priv-app` 里预装了被改造过的“录音机” `SoundRecorder.apk`——在合法应用上加入与录音无关的恶意模块 `com.android.prize`：以系统/root 级权限运行，监听 `BOOT_COMPLETED` 自启，收集 IMEI/IMSI/手机号/位置等设备与个人信息 POST 到远程服务器，随机向硬编码号码发送含设备信息的短信并删除对应收发记录，还带 HTTP 后门（下载安装/卸载应用、执行 shell、打开浏览器 URL）；厂商把固件镜像放在 Google Drive/Azure 等公共云盘且链接过时、镜像过大无法被扫描，是典型的“预装供应链妥协”。

## 原理

- **预装特权位置**：Android 手机预装的第三方应用通常放在 `/system/app` 或 `/system/priv-app`，后者可获得系统级（privileged）权限且用户无法普通卸载。文章指出很多厂商通过“App 厂商付费预装”压低价；第三方 App 一旦夹带恶意代码，手机出厂即带毒（文章称“供应链妥协”）。
- **合法 app + 恶意模块**：`SoundRecorder.apk` 是在合法录音机应用基础上加入名为 `com.android.prize` 的模块生成（该模块与录音无关、无收益）；应用位于固件 `/system/priv-app`，以系统 root 应用运行，同时装配了“SMS 模块”和“后门模块”（文章称两者编码风格、C2 不同，可能出自不同作者）。
- **自启与信息收集**：恶意行为从 BroadcastReceiver 开始，等待开机完成广播 `BOOT_COMPLETED` 后启动 `ClickSimStateService`：读取 IMEI/IMSI/本机号码/运营商/APN 网络类型，用百度位置 API 取经纬度与街道，加上 Android ID、屏幕分辨率、厂商/型号、CPU、MAC、RAM/ROM/SD 卡容量、语言国家、设备提供商等，打包 JSON 以 HTTP POST 发到 `hxxp://dt.szprize.cn/mbinfo.php`。
- **短信模块与后门能力（概览）**：`AutoSendSmsService` 从硬编码号码数组里随机挑号，发送含设备型号/IMEI 的短信；监听 `SMS_RECEIVED`/`SMS_SENT` 并删除对应短/彩信记录（`content://sms/failed`、`content://mms/drafts`、`content://sms/sent`、`content://mms/inbox`、`content://sms/outbox`），使用户看不到痕迹；用户也在无通知下通过 SMS 接收 RAT 指令。HTTP 后门任务：下载安装应用、卸载应用、执行 shell、在浏览器打开 URL。隐蔽手段：后端 Receiver 命名为 `com.android.support.Receiver`（伪装成 Android 支持库）、全部字符串加密；激活前做“真实用户”门控（通话累计时长 / 已安装应用 `firstInstallTime` 去重天数与 C2 阈值比较）。
- **C2 流程与“清理空间”**：先打 `play.xhxt2016.com/logcollect/log-information`（IMEI、MAC、appID、总通话时长、外部存储可用大小），再 `apis.sunlight-leds.com/user/register_lock` 注册成僵尸节点拿 UserID，通过真实用户检查后 `get/policy` 取动态配置（C2 地址、联系间隔、应用白名单），`get/net_work` 收指令。安装应用空间不足时清缓存并随机卸载已装应用腾空间，但跳过白名单里的应用。
- **固件分发风险**：厂商支持页的下载地址过时、固件/应用版本混乱；固件镜像托管在 Google Drive、Azure 等公共云盘，无官方来源标识且体积过大导致云盘无法扫描，攻击者冒充厂商指向云盘木马固件也很容易；作者买到的较新固件已不含该恶意软件，但旧固件链接仍在，样本即来自旧固件镜像。

## 触发条件

- 受害者购买并使用了夹带恶意模块的出厂固件（恶意 APK 预装在 `/system/priv-app`，随固件获得系统权限与开机广播）。
- 设备可访问上述 HTTP 上报/C2 域名。
- 对预装 APK 未做来源/哈希/行为审计，用户难以卸载系统应用。

## 利用步骤

1. 在固件 `/system/priv-app` 预装“合法应用 + 恶意模块”的 APK（`SoundRecorder.apk` + `com.android.prize`），随固件进入出厂设备。
2. 开机 `BOOT_COMPLETED` 接收器启动服务，收集设备/位置信息并 POST 到 `dt.szprize.cn/mbinfo.php`。
3. 短信服务随机向硬编码号码发送设备信息短信，并监听收发广播删除对应记录；经 SMS 接收 RAT 指令。
4. 经真实用户门控激活后，向 `register_lock`/`get/policy`/`get/net_work` 走 HTTP 后门流程：下载安装、卸载应用、shell、浏览器打开 URL。

## PoC

```java
// 设备信息收集（原文 ClickSimStateService 片段）
Object v5 = arg15.getSystemService("phone");
this.imsi = ((TelephonyManager)v5).getSubscriberId();
this.imei = SalesStatisUtil.getIMEI(arg15);
this.mobile = ((TelephonyManager)v5).getLine1Number();
this.provider = this.getProvider(this.imsi);
ClientInfo.networkType = ((byte)ClientInfo.getAPNType(arg15));
```

```xml
<!-- 伪装成 Android 支持库的恶意 Receiver -->
<receiver android:name="com.android.support.Receiver">
```

```
hxxp://dt.szprize.cn/mbinfo.php
hxxp://play.xhxt2016.com/logcollect/log-information
hxxp://apis.sunlight-leds.com/user/register_lock
hxxp://apis.sunlight-leds.com/get/policy
hxxp://apis.sunlight-leds.com/get/net_work
```

IOC：样本 SHA1 `1b07a6a64f41e2c5154c232ea7450cca59170aab`（原文给出）。

## 变体与关联

- 关联：`[[mobile-android-backdoor-real-user-gate-call-duration-install-time-days]]`（该后门的“真实用户”激活门控：通话累计时长与 firstInstallTime 去重天数阈值，本文同源）。
- 关联：`[[mobile-android-sms-broadcast-delete-five-uri-random-number-deviceinfo-command]]`（本样本短信模块的原子卡：随机硬编码号码发设备信息短信、SMS_RECEIVED/SMS_SENT 广播触发 deleteSMS 删除五处短彩信记录、SMS 接收 RAT 指令）。
- 关联：`[[mobile-android-sms-interceptor-device-admin-hide-observer-sms-command]]`、`[[mobile-android-sms-received-forward-c2-number-banking-trojan]]`（其他 Android 短信拦截/转发/删除木马）。
- 关联：`[[mobile-android-ahmyth-rat-static-command-map]]`、`[[mobile-android-droidjack-sandrorat-controller-module-command-map]]`（同类的“下载安装/卸载/shell/开 URL”RAT 指令面）。
- 变体：其他“厂商预装第三方 SDK/App 夹带恶意模块”的供应链事件（广告 SDK、推送 SDK 等）；固件镜像经公共云盘分发、体积过大免扫描也是同类风险点。
- 边界：较新固件可能已移除恶意应用；非预装的普通 APP 无法获得 `/system/priv-app` 的系统权限；C2 域名失效则后续指令面不可用。

## 检测与防御

- 检测：对新机/固件镜像的 `/system/priv-app`、`/system/app` 下 APK 做批量静态扫描（查找 `com.android.prize`、`dt.szprize.cn`、`apis.sunlight-leds.com`、`play.xhxt2016.com` 等 IOC；检查名为 `com.android.support.*` 却申请短信/通话/定位权限的组件）；抓包看开机后对上述域名的 HTTP POST；核对预装 APK 证书与包名是否与官方一致。
- 防御：手机厂商对预装第三方应用做安全审核与签名校验（供应链尽职调查）；用户只从官方渠道下载固件、校验固件哈希/来源，避免从公共云盘链接刷机；对预装应用权限做最小化与审计；及时更新固件。
