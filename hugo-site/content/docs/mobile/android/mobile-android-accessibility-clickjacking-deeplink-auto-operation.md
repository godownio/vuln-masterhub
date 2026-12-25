---
id: mobile-android-accessibility-clickjacking-deeplink-auto-operation
title: Android 无障碍模拟点击劫持：用目标 App 的 URI scheme 拉起其导出页面，遍历 AccessibilityNodeInfo 按文案/资源 id 找到关注/点赞控件并 performAction(ACTION_CLICK) 自动操作
type: scenario
domain: mobile
path: mobile/android
technique: android-accessibility-simulated-click-deeplink-auto-operation
tags:
- android
- accessibility-service
- clickjacking
- simulated-click
- deeplink
- ui-automation
- mobile
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1488
  verified_at: '2026-12-21T22:41:22+08:00'
  notes: 已对照原文及关键图片（smali 资源 id/performAction 0x0010/拉起 Intent）核对机制与步骤；商业应用包名与 scheme 已匿名化为占位符，未泄漏；原文未给受影响版本区间，未设 affected_versions；dedup 仅 self 命中与 related 候选，非同链。
url: /docs/mobile/android/mobile-android-accessibility-clickjacking-deeplink-auto-operation/
draft: false
kb_aliases:
- Android 无障碍模拟点击
- Accessibility 点击劫持
- 无障碍自动关注
- AccessibilityService 模拟点击
- performAction ACTION_CLICK
- 拉起目标页面自动点击
---

## 一句话结论

一款互粉/推广类 App 获批无障碍（AccessibilityService）权限后，先用目标短视频 App 导出的 URI scheme（`<目标scheme>://profile/<uid>` + `setPackage(目标包名)` + `ACTION_VIEW`）拉起目标用户的个人主页，再由无障碍服务在窗口节点树里按文案（"关注"/"Follow"）和资源 id（如 `<目标包名>:id/follow_button`、`like_button`）定位控件，调用 `AccessibilityNodeInfo.performAction(0x0010 /* ACTION_CLICK */)` 自动完成关注/点赞——全程不需要用户点击，也不需要目标 App 配合。

## 原理

- **无障碍服务能跨应用读 UI 并注入动作**：AccessibilityService 开启后可遍历当前窗口的 `AccessibilityNodeInfo` 树，读取 `text`/`resource-id`/`class`，并调用 `performAction(ACTION_CLICK)` 让控件执行点击。原文 smali 中：找到文本为"…关注"或"…Follow"的节点后 `const/16 v1, 0x0010` → `AccessibilityNodeInfo->performAction(I)Z`，日志为"找到关注按钮 / 点击关注按钮 isClickFollow : <bool>"。
- **先拉起目标页面**：攻击 App 构造 `Intent(android.intent.action.VIEW)`、`setPackage(<目标包名>)`、`setData(Uri.parse("<目标scheme>://profile/<uid>"))` 后 `startActivity`（原文日志：`START u0 {act=android.intent.action.VIEW dat=...://profile/<uid> pkg=<目标包名> cmp=<目标个人页Activity>}`）。目标 App 为正常分享/被第三方打开而导出该 Activity，任何 App 都能这样拉起。
- **按资源与文案定位**：无障碍服务静态初始化里内置目标包名数组、目标 Activity 白名单（主页/个人页/照片页/申诉页等）与目标资源 id 数组（关注按钮、点赞按钮、滑动容器等）；在无障碍事件回调里只处理目标包名事件，再按 `text` 比对或 `resource-id` 匹配找按钮。
- **授权门槛**：无障碍服务须用户在系统设置中手动启用（弹窗提示"监测您的操作 / 检索窗口内容"）；原文指出可用系统 overlay 漏洞（CVE-2017-0752）或"自动抢红包 / 免 root 安装 / 互粉"等理由降低开启门槛。
- **为什么难防**：页面导出是为了分享体验，导出即对所有 App 开放；无障碍权限一旦授予，系统不对第三方 App 做隔离，目标页面无法区分真人点击与无障碍模拟点击。

## 触发条件

- 目标 App 把被操作页面（如用户主页）导出，且能通过 scheme/deep link 指定目标对象（uid 等）拉起；
- 攻击 App 已获批无障碍权限（用户手动开启，或借助 overlay 类漏洞/诱导话术）；
- 目标页面上的关键控件能通过 text 或 resource-id 稳定定位；
- 目标 App 未屏蔽无障碍点击（见防御）。

## 利用步骤

1. 反编译目标 App，记录导出的 Activity、scheme 格式（如 `<scheme>://profile/<uid>`）与关键控件文案/资源 id。
2. 攻击 App 内声明 `AccessibilityService`（xml 配置目标包名白名单），引导用户在无障碍设置中开启。
3. 无障碍服务注册目标包名窗口事件，准备页面与按钮识别表。
4. 对批量 uid 依次 `startActivity` 打开 `<scheme>://profile/<uid>`（`setPackage` 锁定目标 App）。
5. 等目标页出现关注按钮后，在节点树按文案/资源 id 找到节点并 `performAction(0x0010)`；按需继续点赞、滑动（swipe 容器）等操作。
6. 原文另给 adb 验证：`adb shell am start -n <目标包名>/<目标Activity> -d "<目标scheme>://profile/<uid>"`。

## PoC

```java
// 拉起目标用户主页（原文插件方法 a(Context, uid) 的等价 Java 逻辑）
Intent i = new Intent(Intent.ACTION_VIEW);
i.setPackage("<目标包名>");
i.setData(Uri.parse(String.format("<目标scheme>://profile/%s", uid)));
startActivity(i);

// 无障碍回调中定位并模拟点击（原文无障碍服务等价逻辑）
if ("关注".equals(text) || "Follow".equals(text)) {
    node.performAction(AccessibilityNodeInfo.ACTION_CLICK); // 常量值 0x0010
}
```

```text
adb shell am start -n <目标包名>/<目标Activity> -d "<目标scheme>://profile/18070291"
```

## 变体与关联

- 变体：同一原语也用于自动抢红包、应用市场免 root 自动安装、自动同意权限弹窗、批量点赞/私信等；不依赖 deep link 时可用 `performGlobalAction`/`dispatchGesture` 做点击与滑动。
- 关联：[[mobile-android-remote-assistance-apk-accessibility-mediaprojection-webrtc]]（无障碍作为远控核心能力）、[[mobile-android-spynote-fake-police-accessibility-credential-theft]]（无障碍滥用类）；同文的 [[mobile-android-accessibility-simulated-click-local-backup-theft]]（无障碍模拟点击驱动厂商本地备份窃取全机数据）。
- 边界：目标 Activity 不导出或被权限保护时 deep link 拉不起来；目标 App 若屏蔽无障碍点击（见下）则简单 `ACTION_CLICK` 失效，但攻击者可只负责拉起页面、把点击留给用户，仍能达成推广目的。

## 检测与防御

- 防御（原文方案零）：在被保护页面重写 `View.performAccessibilityAction(int action, Bundle args)` 或给关键控件 `setAccessibilityDelegate`，过滤 `ACTION_CLICK`/`ACTION_LONG_CLICK`（甚至对所有无障碍事件直接 `return true`），使模拟点击无效；代价是影响真实无障碍用户，且攻击者可把点击留给用户完成。
- 防御（原文方案二，可靠）：把导出 Activity 改为不导出，另导出 Service，在 `onBind` 返回的接口里用 `Binder.getCallingUid()` → `PackageManager.getNameForUid(uid)` + 应用签名白名单校验调用方后再启动受保护 Activity（详见 [[mobile-android-exported-activity-referrer-caller-verification-bypass]]）。
- 检测：应用被非预期 scheme 拉起后短时间内出现批量关注/点赞；无障碍服务列表出现陌生 App；日志中异常包频繁触发无障碍事件；关键操作加二次确认/人机校验。
