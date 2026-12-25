---
id: mobile-android-exported-activity-referrer-caller-verification-bypass
title: Android 导出 Activity 调用方校验绕过：getCallingPackage 对 startActivity 返回 null，Intent.EXTRA_REFERRER/EXTRA_REFERRER_NAME/onProvideReferrer 可伪造 getReferrer，反射 mReferrer 亦源自调用者上报的 getBasePackageName
type: scenario
domain: mobile
path: mobile/android
technique: android-exported-activity-referrer-spoof-caller-check-bypass
tags:
- android
- exported-activity
- referrer
- caller-verification-bypass
- intent-extra
- binder-uid
- mobile
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1488
  verified_at: '2026-12-21T22:41:26+08:00'
  notes: 已对照原文及源码/演示截图核对 getCallingPackage/getReferrer/EXTRA_REFERRER/mReferrer 与 Service+Binder.getCallingUid 方案；包名已匿名化；原文未给受影响版本，未设 affected_versions；dedup 仅 self 命中与 related 候选，非同链。
url: /docs/mobile/android/mobile-android-exported-activity-referrer-caller-verification-bypass/
draft: false
kb_aliases:
- Android Referrer 伪造
- getReferrer 绕过
- mReferrer 反射校验绕过
- getCallingPackage null
- 导出 Activity 调用方校验
- EXTRA_REFERRER 伪造
- ContextImpl packageName hook
---

## 一句话结论

导出 Activity 常试图用 `getCallingPackage()`、`getReferrer()` 或反射 `Activity.mReferrer` 识别调用方（如"只允许某合作 App 打开"）。但 `getCallingPackage()` 只在调用方使用带 requestCode 的 `startActivityForResult` 时有值、`startActivity` 时为 `null`；`getReferrer()` 优先返回调用方可控的 `Intent.EXTRA_REFERRER` / `EXTRA_REFERRER_NAME`（官方源码注释写明"not a security feature — applications can spoof it"）；反射到的 `mReferrer` 也只是调用方经 `ActivityThread.execStartActivity` 上报的 `who.getBasePackageName()`，可在自身进程反射/hook `ContextWrapper`/`ContextImpl` 的 packageName 伪造。原文 demo 实测伪造后 `getCallingPackage = null`、`getReferrer = android-app://<伪造包名>`，而 `mReferrer` 仍是攻击者真实包名。可靠做法是导出 Service + `Binder.getCallingUid()` 验签。

## 原理

- **getCallingPackage() 的盲区**：源码 `ActivityManagerNative.getDefault().getCallingPackage(mToken)`；官方文档注明若调用方未用带 requestCode 的 `startActivityForResult`，返回 null。无法限制调用方式，不可用于鉴权。
- **getReferrer() 可被 extra 覆盖**（Android 5.1 / API 22+）：源码顺序为 `intent.getParcelableExtra(Intent.EXTRA_REFERRER)` → `intent.getStringExtra(Intent.EXTRA_REFERRER_NAME)` → 最后才回退到系统记录的 `mReferrer`（构造 `android-app://<pkg>`）。调用方可：
  - `intent.putExtra(Intent.EXTRA_REFERRER, Uri.parse("android-app://<白名单包名>"))`；
  - `intent.putExtra(Intent.EXTRA_REFERRER_NAME, "android-app://<白名单包名>")`；
  - 覆写调用方 Activity 的 `onProvideReferrer()` 返回伪造 URI。
- **反射 mReferrer 也不可靠**：保护方 `Class.forName("android.app.Activity").getDeclaredField("mReferrer").setAccessible(true)` 取值并做签名校验；mReferrer 来自 `ActivityThread.execStartActivity` 里 `who.getBasePackageName()` 上报给 AMS 的调用包名——攻击者可在自身进程反射或 hook `ContextWrapper`/`ContextImpl` 关于 packageName 的 Method/Field，让 `getBasePackageName()` 返回白名单包名后再 `startActivity`，从而伪造 mReferrer。
- **原文 demo**：保护方在 Android 5.1+ 反射 mReferrer 并比对调用方签名（SHA-256），不通过则 `onDestroy()`；攻击 demo 用 `EXTRA_REFERRER` 伪造后页面输出 `mReferrer = <攻击者真实包名>`、`Sign(SHA-256) = <...>`、`getCallingPackage = null`、`getReferrer = android-app://<伪造包名>`，证明 getCallingPackage/getReferrer 两条校验都能被绕过。
- **可靠方案（Service 中转）**：不导出 Activity，改为导出 `Service`；`onBind` 返回 AIDL Stub，在方法内用 `Binder.getCallingUid()`（内核给出，调用方无法伪造）→ `getPackageManager().getNameForUid(uid)` 取包名 → 用包管理器取签名哈希与白名单比对，通过后再在 Service 内启动受保护 Activity。
- **正交的另一道防线**：重写 `View.performAccessibilityAction`/`AccessibilityDelegate` 过滤 `ACTION_CLICK` 等无障碍事件（见 [[mobile-android-accessibility-clickjacking-deeplink-auto-operation]]）。

## 触发条件

- 目标 App 导出 Activity，并以 `getCallingPackage()` / `getReferrer()` / 反射 `mReferrer` 作为调用方鉴权依据（常见于"仅允许合作方 App 打开"的受保护页面）；
- 攻击 App 能构造指向该 Activity 的显式 Intent（Activity 导出即可）并附加 extra；
- `getReferrer()` 路径要求目标设备 Android 5.1+（API 22+）；
- 若保护代码对 `getCallingPackage()==null` 默认放行或只做弱判断，则更易绕过。

## 利用步骤

1. 反编译目标 App，定位导出 Activity 的权限判断方式（`getCallingPackage` / `getReferrer` / 反射 `mReferrer` / 签名白名单）。
2. 若依赖 `getCallingPackage()`：用普通 `startActivity`（非 result）启动，调用方包名为 null，观察是否放行。
3. 若依赖 `getReferrer()`：用下述任一方式伪造白名单 URI 后启动。
4. 若依赖反射 `mReferrer`：在自身进程 hook/反射 `ContextImpl` 的 packageName（如 `mBasePackageName`/`mOpPackageName` 或 `getBasePackageName`/`getOpPackageName`），使上报给 AMS 的包名为白名单包，再启动目标 Activity。
5. 进入受保护页面后按业务完成后续操作；长期利用则继续找未校验签名的 Service/Provider 等更弱鉴权面。

## PoC

```java
// 1) 伪造 getReferrer：EXTRA_REFERRER
Intent i = new Intent();
i.setClassName("<目标包>", "<目标导出Activity>");
i.putExtra(Intent.EXTRA_REFERRER, Uri.parse("android-app://<白名单包名>"));
startActivity(i);

// 1b) 字符串形式 EXTRA_REFERRER_NAME
i.putExtra(Intent.EXTRA_REFERRER_NAME, "android-app://<白名单包名>");

// 1c) 调用方 Activity 覆写
@Override public Uri onProvideReferrer() {
    return Uri.parse("android-app://<白名单包名>");
}

// 2) 反射读取 mReferrer（原文保护方的校验方式）
Class<?> c = Class.forName("android.app.Activity");
java.lang.reflect.Field f = c.getDeclaredField("mReferrer");
f.setAccessible(true);
String mReferrer = String.valueOf(f.get(this));
```

```text
原文 demo 输出（用 EXTRA_REFERRER 伪造后）：
mReferrer = <攻击者真实包名> | Sign(SHA-256) = <...>
getCallingPackage = null
getReferrer = android-app://<伪造包名>
```

## 变体与关联

- 变体：经浏览器中转（Web 链接 → 目标导出 Activity）以浏览器 Referrer 打开；`onProvideReferrer` 覆写；`ContextImpl` packageName hook 影响 `ActivityThread.execStartActivity` 上报的 `who.getBasePackageName()`。
- 关联：[[mobile-android-exported-activity-enumerate-unauth-business-function]]、[[mobile-android-exported-activity-unauth-changepassword-phishing]]（导出 Activity 鉴权缺失类）；[[mobile-android-exported-service-record-audio-permission-redelegation]]（导出 Service 越权，未做验签——本卡 Service 中转方案正是其加固）；[[mobile-android-accessibility-clickjacking-deeplink-auto-operation]]。
- 边界：Android 官方明确 getReferrer 不是安全特性；Android 11+ 包可见性/`queries` 会影响能否发起显式 Intent；导出 Activity 加 `android:permission`（signature 级）或改用 Service + `getCallingUid` 校验才可靠。

## 检测与防御

- 防御：不要用 `getCallingPackage()`/`getReferrer()`/`mReferrer` 做鉴权；导出 Activity 加 `android:permission`（`protectionLevel=signature`）或改为不导出；必须跨 App 调用时用导出 Service + `Binder.getCallingUid()` + `PackageManager.getNameForUid/getPackageInfo` 校验包名与签名哈希白名单。
- 检测：导出 Activity 收到 `getCallingPackage()==null` 或 `getReferrer()` 包名与业务预期不符；记录 Intent 里的 `EXTRA_REFERRER*` 是否被客户端注入；对白名单调用做服务端/接口层复核。
