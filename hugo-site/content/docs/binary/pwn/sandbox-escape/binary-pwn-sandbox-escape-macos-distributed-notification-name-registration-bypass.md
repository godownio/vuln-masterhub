---
id: binary-pwn-sandbox-escape-macos-distributed-notification-name-registration-bypass
title: macOS App Sandbox 分布式通知绕过：name=nil 的全局注册被沙箱拦截，但按显式通知名注册 CFNotificationCenterAddObserver 放行，沙箱内可监听下载/新装应用/蓝牙等系统事件
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: macos-distributed-notification-name-registration-bypass
tags:
- macos
- app-sandbox
- sandbox-escape
- sandbox-bypass
- distributed-notifications
- cfnnotificationcenter
- privacy
- infoleak
- mojave
cve: []
severity: medium
confidence: high
affected_versions: macOS Mojave（已打全补丁；原文称可能影响其他 macOS 版本）
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1389
  verified_at: '2026-12-19T16:59:39+08:00'
  notes: 已对照原文及4张图核对：name=nil 被沙箱拦截与按显式通知名注册放行的 API/代码/日志/通知名清单一致；affected_versions 依原文注明 Mojave（已打补丁）；无 CVE；未验证点：原文未对更高版本 macOS 实测。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-macos-distributed-notification-name-registration-bypass/
draft: false
kb_aliases:
- macOS 沙箱分布式通知绕过
- Mojave 沙箱限制绕过
- DistributedNotificationCenter 嗅探
- CFNotificationCenterAddObserver 按名注册
- com.apple.DownloadFileFinished
- 沙箱内监听系统通知
---

## 一句话结论

macOS App Sandbox 只拦截 `name` 参数为 `nil` 的“全局”分布式通知注册（沙箱内会打印 `*** attempt to register for all distributed notifications thwarted by sandboxing.`），但并不阻止沙箱内进程用显式通知名（如 `com.apple.DownloadFileFinished`）调用 `CFNotificationCenterAddObserver(CFNotificationCenterGetDistributedCenter(), ...)` 注册监听。在沙箱外先用全局监听器枚举出通知名，再回到沙箱内按名逐个注册，沙箱应用就能收到本应被隔离的跨进程分布式通知（下载文件路径、新装应用、最近使用文档、已加载 kext、蓝牙/HID 设备、卸载卷等），在已打全补丁的 macOS Mojave 上仍然有效。

## 原理

- 分布式通知通过 `DistributedNotificationCenter` 跨任务边界广播 `NSNotification`；核心 CF 接口为 `CFNotificationCenterAddObserver(CFNotificationCenterGetDistributedCenter(), nil, callback, name, nil, CFNotificationSuspensionBehaviorDeliverImmediately)`。其中 `name` 为 `nil` 表示“监听所有分布式通知”，回调的 `name_cf`、`object`、`userInfo` 会随具体通知携带不同内容（例如 `com.apple.DownloadFileFinished` 的 `object` 就是下载完成的文件完整路径）。
- 非沙箱进程用 `name=nil` 可以收到所有系统/应用广播：`com.apple.screenIsLocked` / `com.apple.screenIsUnlocked`、`com.apple.screensaver.didlaunch` / `didstart` / `willstop` / `didstop`、`IOBluetoothDeviceDisableScan`、`com.apple.CFNetwork.CookiesChanged.<hash>`、`com.apple.DownloadFileFinished` 等。`NSDistributedNotificationCenter` 的 `addObserver:selector:name:object:suspensionBehavior:` 是等价的 ObjC 入口。
- 沙箱内再注册 `name=nil` 时，CoreFoundation 会生成报告并拒绝该注册（调用栈 `__CFGenerateReport` → `__CFXNotificationRegisterObserver` → `_CFXNotificationRegisterObserver` → `-[NSDistributedNotificationCenter addObserver:selector:name:object:suspensionBehavior:]`），日志提示 `*** attempt to register for all distributed notifications thwarted by sandboxing.`。
- 缺陷在于沙箱只拦了 `name=nil` 这一种写法，没有按“是否订阅分布式通知中心”来拦截：把同一个 API 的 `name` 换成具体字符串（如 `@"com.apple.DownloadFileFinished"`）后在沙箱内注册成功并正常收到通知。
- 通知名可以提前枚举：在沙箱外（或无沙箱限制的进程里）挂一个 `name=nil` 的全局监听器，收集广播出来的通知名与字段（也可用带分布式通知监视器的第三方框架）；回到沙箱内对每个感兴趣的名字按名注册即可。由于按名注册不受限制，逐个注册最终可收到“所有”分布式通知。
- 值得关注的敏感通知（原文列举，非完整清单）：
  - 新安装的应用：`com.apple.LaunchServices.applicationRegistered`，userInfo 含 `bundleIDs`。
  - Xcode 打开的源文件：`com.apple.dt.Xcode.notification.IDEEditorCoordinatorDistributedDidCompleteNotification`，userInfo 含 `com.apple.dt.Xcode.editorCoordinatorCompletion.fileURL`（形如 `/Users/patrick/Documents/GitHub/.../Lid.m`）。
  - 正在使用的应用 / 最近文档：`com.apple.sharedfilelist.change`，object 形如 `com.apple.LSSharedFileList.ApplicationRecentDocuments/com.apple.ichat`。
  - 已加载的内核扩展：`Loaded Kext Notification`，userInfo 含 `kextname`、`kextpath`、`signaturetype`。
  - 已下载的文件：`com.apple.DownloadFileFinished`，object 为文件路径；原文称浏览器下载（包括隐身模式下载）也会广播。
  - HID 设备：`com.apple.MultitouchSupport.HID.DeviceAdded`，userInfo 含 Device ID、Surface Width/Height、Device Type（Trackpad）等。
  - 蓝牙设备：`com.apple.bluetooth.status`，userInfo 含 `CONNECTED_DEVICES`（ADDRESS、NAME、VENDOR_ID、PRODUCT_ID）等。
  - 卸载卷（USB 等）：`com.apple.unmountassistant.process.start`，userInfo 含 `VolumeURL`（`file:///Volumes/...`）与 `VolumeRefNum`。
- 边界：沙箱内依然读不到下载文件的内容（受其他沙箱规则限制），泄露的是文件名/路径/设备名等元数据；作者认为这未必算传统“安全漏洞”，但明确违反 macOS 沙箱隔离的设计目标。

## 触发条件

- 目标应用运行在 macOS App Sandbox 内（Xcode Capabilities 的 App Sandbox = ON，或签名 entitlements 含 `com.apple.security.app-sandbox`）。
- 系统为已打全补丁的 macOS Mojave（原文在 Mojave 上验证，日志 OS Version 18B75、另一截图 18A391；原文称可能延伸至其他 macOS 版本）。
- 攻击者已获知目标通知名（沙箱外枚举或已知系统通知名），并在沙箱内以该名字调用 `CFNotificationCenterAddObserver`。
- 被监听的通知确实由系统/其他进程广播，且 `object`/`userInfo` 中携带敏感元数据。

## 利用步骤

1. 在沙箱外写一个全局监听器，枚举分布式通知名：`CFNotificationCenterAddObserver(CFNotificationCenterGetDistributedCenter(), nil, callback, nil, nil, CFNotificationSuspensionBehaviorDeliverImmediately)`（或 `NSDistributedNotificationCenter addObserver:selector:name:object:`），打印 `name_cf`、`object`、`userInfo`。
2. 从输出中挑选感兴趣的通知名（如 `com.apple.DownloadFileFinished`、`com.apple.sharedfilelist.change`、`com.apple.bluetooth.status`、`com.apple.LaunchServices.applicationRegistered` 等）。
3. 在沙箱应用的 `applicationDidFinishLaunching:` 里，对每个名字调用同一个 API，把 `name` 传具体字符串：
   ```objc
   NSString* name = @"com.apple.DownloadFileFinished";
   CFNotificationCenterAddObserver(CFNotificationCenterGetDistributedCenter(), nil,
       callback, (CFStringRef)name, nil, CFNotificationSuspensionBehaviorDeliverImmediately);
   ```
4. 回调中打印/外带 `name_cf`、`userInfo`、`object`：
   ```objc
   static void callback(CFNotificationCenterRef center, void *observer, CFStringRef name_cf,
                        const void *object, CFDictionaryRef userInfo)
   {
       NSLog(@"event: %@", (__bridge NSString*)name_cf);
       NSLog(@"user info: %@", userInfo);
       NSLog(@"object: %@", (__bridge id)object);
   }
   ```
5. 验证：同一份代码在沙箱内注册 `name=nil` 会得到 `*** attempt to register for all distributed notifications thwarted by sandboxing.`；换成具体名字后可收到 `event: com.apple.DownloadFileFinished` 且 `object: /Users/user/Downloads/xxx.mov`。
6. 对枚举出的其余通知名重复步骤 3，最终把沙箱内能收到的通知覆盖到“全部”。

## PoC

待监听名称集合（原文 PoC 以一串名字逐个注册，下为节选）：

```objc
// 沙箱内：name 传 nil 被拦截
CFNotificationCenterAddObserver(CFNotificationCenterGetDistributedCenter(), nil, callback,
    nil, nil, CFNotificationSuspensionBehaviorDeliverImmediately);
// -> *** attempt to register for all distributed notifications thwarted by sandboxing.

// 沙箱内：改成按名称注册即可收到
NSString* name = @"com.apple.DownloadFileFinished";
CFNotificationCenterAddObserver(CFNotificationCenterGetDistributedCenter(), nil,
    callback, (CFStringRef)name, nil, CFNotificationSuspensionBehaviorDeliverImmediately);
```

沙箱内按名注册后收到的输出示例：

```text
event: com.apple.DownloadFileFinished
user info: (null)
object: /Users/user/Downloads/thePeeTapes.mov
```

其他通知名（节选）：

```text
com.apple.LaunchServices.applicationRegistered
com.apple.dt.Xcode.notification.IDEEditorCoordinatorDistributedDidCompleteNotification
com.apple.sharedfilelist.change
com.apple.MultitouchSupport.HID.DeviceAdded
com.apple.bluetooth.status
com.apple.unmountassistant.process.start
Loaded Kext Notification
```

## 变体与关联

- 同类“黑名单只挡了一种参数取值”的绕过：只拦了 `name=nil`（通配）却没拦逐项按名注册——凡是“通配被禁、枚举可用”的权限/订阅检查都可套用同一思路（按名单逐项打开）。
- 枚举端可换成沙箱外的任何未受限进程（普通 App、脚本、LaunchAgent），或使用自带分布式通知监视器的框架收集通知名后再在沙箱内复用。
- 关联：[[pentest-privilege-escalation-macos-mouse-keys-keyboard-click-tcc-prompt-bypass]]（另一条 macOS 沙箱/TCC 约束绕过：用键盘事件代替被拦截的合成鼠标事件）、[[code-analysis-cve-2018-4196-macos-dock-unserializecftype-uninitialized-pointer-sandbox-escape]]（macOS Dock 沙箱逃逸的 CVE 根因卡，属内存破坏类真逃逸）。
- 边界：原文未给出“一次注册全部名字”的官方 API，需要逐个名字循环注册；泄露内容以元数据为主，不含文件内容本身。

## 检测与防御

- 检测：在沙箱应用中审计 `CFNotificationCenterAddObserver(CFNotificationCenterGetDistributedCenter(), ..., name != nil, ...)` 与 `NSDistributedNotificationCenter` 的按名订阅行为；EDR/EndpointSecurity 可关注沙箱进程对 `com.apple.DownloadFileFinished` 等系统通知名的监听；也可在沙箱外全局监听器里观察本机进程是否在做分布式通知嗅探。
- 修复方向：沙箱应对沙箱内进程订阅分布式通知中心做整体限制（无论 `name` 是否为 `nil`），或仅放行沙箱专属通知域；过滤掉 `object`/`userInfo` 中的路径及设备元数据。
- 加固：敏感通知不要携带完整文件路径/设备名；沙箱 profile 禁止分布式通知订阅；App Store 审核检查应用是否注册系统级分布式通知名。
