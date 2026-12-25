---
id: mobile-android-exported-service-record-audio-permission-redelegation
title: 导出 Service 权限再委托：第三方应用显式 startService 触发受害者应用的录音 Service，无 RECORD_AUDIO 权限也能以受害者身份录音
type: scenario
domain: mobile
path: mobile/android
technique: android-exported-service-permission-redelegation-audio-record
tags:
- android
- exported-component
- service
- permission-delegation
- privacy
- mediarecorder
- mobile
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1096
  verified_at: '2026-12-12T23:05:15+08:00'
  notes: 已通读全文并核对图48/49/56：Manifest中RecorderService exported=true且无permission、startRecording使用MediaRecorder.setAudioSource(1)与getExternalStoragePublicDirectory(DIRECTORY_DOWNLOADS)/allsafe_rec_时间戳、ps显示宿主u0_a141，与卡片一致；Android8.0后台限制与startForegroundService见原文；无比赛名无来源字段；原文未给受影响版本不设versions；未复跑。
url: /docs/mobile/android/mobile-android-exported-service-record-audio-permission-redelegation/
draft: false
kb_aliases:
- 导出 Service 权限再委托
- RecorderService 录音
- 借用应用权限录音
- exported service 越权
- permission re-delegation
---

## 一句话结论

当应用在 `AndroidManifest.xml` 中声明 `android:exported="true"` 且不加 `android:permission` 的 Service，并在 Service 里用应用自身已获授权的 `RECORD_AUDIO` 权限操作 `MediaRecorder` 录音时，任何第三方应用只要显式 `startService`/`startForegroundService` 指定该组件，就能借用受害者应用的权限与身份完成录音——攻击者自身不需要申请录音权限，录音文件由受害者应用写入其可访问的存储路径。

## 原理

- **组件导出即对外开放**：`exported="true"` 的 Service 可被任意应用通过显式 `Intent`（`setComponent`/`setClassName`）启动；没有 `android:permission` 时系统不做调用者鉴权。
- **权限检查发生在受害者进程**：Android 的运行时权限按 UID 授予，Service 运行在受害者应用进程（同一 UID）内。`MediaRecorder.setAudioSource(MIC)`/`start()` 时系统检查的是受害者 UID 是否持有 `RECORD_AUDIO`；受害者已授权，因此调用成功。攻击者进程从未申请该权限，却借受害者的权限完成了敏感操作，即“权限再委托”（permission re-delegation）。
- **数据落到受害者可控路径**：示例代码把输出文件放在 `getExternalStoragePublicDirectory(DIRECTORY_DOWNLOADS)/allsafe_rec_<时间戳>`，录音在受害者进程内完成；攻击者可通过文件路径读取（取决于 Android 版本的存储访问策略），或结合其它导出组件把文件外带。
- **前台限制**：Android 8.0+ 对后台应用启动 Service 有限制，直接 `startService` 可能抛 `BackgroundServiceStartNotAllowedException`；攻击应用在前台或改用 `startForegroundService` 即可绕过（示例在较新系统中验证过后者）。
- **与普通越权的区别**：这里不需要受害者有漏洞代码逻辑，只需要一个“导出 + 使用本应用权限做敏感操作 + 不校验调用者”的组合；同类问题可出现在短信、定位、相机、文件读写等任何 Service 封装的特权操作上。

## 触发条件

- 目标应用的 Service 在 Manifest 中 `exported="true"` 且无自定义 `permission`（或权限为 normal 且攻击者可获得）。
- Service 内执行依赖应用自身权限的敏感操作（录音、拍照、发短信、读联系人等）。
- 攻击者能安装应用并知道目标包名/组件名（可由 APK 逆向、`pm` 枚举或 intent 探测获得；Android 11+ 需在 Manifest 声明 `<queries>` 或 `QUERY_ALL_PACKAGES`）。
- Android 8.0+ 需处理后台启动限制（前台服务或保持攻击应用前台）。

## 利用步骤

1. 反编译目标 APK，检查 Manifest 中的 `<service android:exported="true">` 及其 `onStartCommand` 实现的敏感操作。
2. 确认该操作依赖的权限（如 `RECORD_AUDIO`）已由目标应用申请并在运行时授予。
3. 攻击应用 Manifest 声明 `<queries><package android:name="<目标包名>"/></queries>` 或 `QUERY_ALL_PACKAGES`。
4. 用显式 Intent 启动目标 Service；Android 8.0+ 若被拒，改用 `startForegroundService(intent)` 或在攻击应用处于前台时启动。
5. 在目标应用进程内触发敏感操作，产物（录音文件等）按目标应用代码写入其路径；再读取或外带。

## PoC

```java
// 攻击应用内
Intent intent = new Intent();
intent.setComponent(new ComponentName(
        "infosecadventures.allsafe",
        "infosecadventures.allsafe.challenges.RecorderService"));
startService(intent);
// Android 8.0+ 若抛 BackgroundServiceStartNotAllowedException：
// startForegroundService(intent);
```

```xml
<!-- 攻击应用 Manifest（Android 11+ 包可见性） -->
<queries>
    <package android:name="infosecadventures.allsafe"/>
</queries>
```

## 变体与关联

- **同类组件**：导出 Activity 直接执行特权操作、导出 BroadcastReceiver 接收指令执行特权操作，都是同一“导出组件 + 权限再委托”模型；见 [[mobile-android-exported-broadcast-receiver-sms-send-forge]]。
- **加固方向**：把敏感 Service 设为 `exported="false"`，或加 `android:permission` 仅允许同签名应用；在 Service 内校验 `Binder.getCallingUid()`/包名与签名。
- **边界**：Service 未导出、目标权限未授予、或 Android 版本限制使后台启动始终失败且无法前台化时链不成立。

## 检测与防御

- **检测**：Manifest 扫描 `exported="true"` 且无 permission 的 Service；运行时监测其它应用启动本应用 Service 的记录（可埋点 `onStartCommand` 的调用来源）；录音/相机等敏感 API 的调用与前台 UI 不一致。
- **防御**：默认 `exported="false"`；敏感组件用 signature 级自定义权限；服务内校验调用者 UID/包名/签名；对外提供的功能改为带用户确认的入口。
