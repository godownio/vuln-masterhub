---
id: mobile-android-intent-scheme-url-browser-bridge
title: 'Android Intent Scheme URL：网页经浏览器 intent: 链接构造任意 Intent 调起 App（action/data/type 语法）'
type: scenario
domain: mobile
path: mobile/android
technique: android-intent-scheme-url-browser-bridge
tags:
- android
- intent
- url-scheme
- browser
- deeplink
- mobile
- attack-surface
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1399
  verified_at: '2026-12-20T00:54:07+08:00'
  notes: 已对照原文与图05核对：Intent Scheme URL 语法 intent:<data>#Intent;action=...;type=...;end、等价 Java、smsto:10000 SENDTO 与 STILL_IMAGE_CAMERA 两个链接、浏览器“网页请求打开相机”确认弹窗均一致；卡内已注明原文仅演示短信/相机、未给文件读取 PoC，定位为低危攻击面说明卡；未在真机复现。
url: /docs/mobile/android/mobile-android-intent-scheme-url-browser-bridge/
draft: false
kb_aliases:
- Intent Scheme URL
- intent: URL 浏览器 调用 App
- intent:#Intent;action=...;end
- Android 网页 调起 相机 短信
- Intent-Based 攻击 Web 桥接
---

## 一句话结论

Android 浏览器支持 `intent:` scheme：网页里的 `<a href="intent:...">` 或 `location.href` 按 Intent Scheme URL 语法（`intent:<data>#Intent;action=...;type=...;end`）描述一个 Intent，由浏览器代为构造并发起——等价于 Java 里 `new Intent(action)` 再 `setData(...)`、`setType(...)`——从而“网页调用 Android 应用”；原文两个链接分别在浏览器确认后调起短信与相机（“网页请求打开‘相机’，确定打开？”）。

## 原理

- **Intent Scheme URL 的语法**：`intent:` 之后是 data，`#Intent;` 起是 Intent 描述段，用分号分隔 `action=...`、`type=...`、extras（如 `S.key=value`）、`component` 等，最后 `end` 收尾。例：`intent:mydata#Intent;action=myaction;type=text/plain;end`。
- **与 Java 等价**：上述 URL 等价于 `Intent intent = new Intent("myaction"); intent.setData(Uri.parse("mydata")); intent.setType("text/plain");`。浏览器解析该 URL 后以自身的身份 `startActivity(intent)`——网页不写 Android 代码也能指定 action/data/type 触发系统或第三方 App 的组件。
- **直接调用系统能力**：`intent:smsto:10000#Intent;action=android.intent.action.SENDTO;end` 指向发短信界面（收件人 10000）；`intent:#Intent;action=android.media.action.STILL_IMAGE_CAMERA;end` 打开相机。两者分别是 SENDTO 与 STILL_IMAGE_CAMERA 隐式 action 的匹配结果。
- **浏览器桥接与确认**：Intent Scheme URL 是 Android 浏览器桥梁，用于间接实现 Intent-Based 攻击（可读取文件或启动调用的应用——原文此句未给文件读取 PoC）。现代 Android 浏览器对 intent: 导航要求用户手势并弹确认框（原文截图：“网页请求打开‘相机’，确定打开？” 取消/打开），用户点“打开”后才真正拉起。
- **第三方 App scheme 的同类面**：网页也可用 `window.location.href='alipays://platformapi/startapp?...'` 这类 App 自定义 scheme 自动拉起该 App（原文演示领红包页，属同一 URL scheme 桥接面；与 intent: 由系统统一构造不同，自定义 scheme 只由对应 App 解析）。
- **原文提到的更深利用（未展开）**：支付宝“应用克隆”在伪协议之外还叠加 WebView 跨域与 `setAllowUniversalAccessFromFileURLs=true` 导致 file 协议跨域读文件——原文仅引用他文，无细节。

## 触发条件

- 受害者在 Android 手机浏览器访问攻击者网页；页面含 `intent:` 链接或（在手势中）跳到 `intent:` URL。
- 目标 action/data/type 能匹配到系统中某导出的 Activity/组件（如 SENDTO、STILL_IMAGE_CAMERA，或目标 App 的 exported 组件）。
- 用户确认浏览器弹出的“网页请求打开…，确定打开？”对话框（现代浏览器）。
- 若只走 `intent:` 基础语法，能做的取决于所匹配组件的导出与权限；未导出的组件不可达。

## 利用步骤

1. 选定要触发的 action / data / type / extras（如发短信 `android.intent.action.SENDTO` + `smsto:`，或相机 `android.media.action.STILL_IMAGE_CAMERA`）。
2. 拼 Intent Scheme URL：`intent:<data>#Intent;action=<action>;type=<type>;...;end`；需要额外参数时在 `#Intent;` 段内加 `S.<key>=<value>` 等条目。
3. 把 URL 放进网页链接 `<a href="...">`；或（若有用户手势）用 `window.location.href='...'` 触发。
4. 受害者在手机浏览器打开页面并点链接，浏览器弹出确认框（原文截图 05：“网页请求打开‘相机’，确定打开？”），点“打开”后对应应用组件被调起。
5. 结合可被隐式 Intent 命中的导出组件（敏感 Activity、文件相关 action 等）评估 Intent-Based 攻击面；原文仅演示了短信/相机。

## PoC

```html
<script>
location.href = "intent:mydata#Intent;action=myaction;type=text/plain;end"
</script>

<a href="intent:smsto:10000#Intent;action=android.intent.action.SENDTO;end">发送短信</a><br/>
<a href="intent:#Intent;action=android.media.action.STILL_IMAGE_CAMERA;end">打开相机</a><br/>
```

等价 Java：

```java
Intent intent = new Intent("myaction");
intent.setData(Uri.parse("mydata"));
intent.setType("text/plain");
```

说明：原文在一次手机浏览器打开的页面里放了这两个链接并截图确认弹窗与拉起结果；未给出文件读取或利用第三方 App 导出组件的具体 payload。

## 变体与关联

- **自定义 scheme 拉起**：第三方 App 注册的 scheme（如 `alipays://platformapi/startapp?...`）可由网页自动拉起对应 App（原文演示自动打开领红包页面，qrcode 失效时领取失败）。
- **组合面**：URL scheme + WebView 跨域配置（`setAllowUniversalAccessFromFileURLs=true`）可演化为 file 协议跨域读文件的“应用克隆”链（原文仅引用，无细节）。
- **相关 Android 导出组件/深链卡**：[[mobile-android-exported-deeplink-webview-externalauth-callback-xss]]、[[mobile-android-intent-redirect-webview-cookie-stored-xss-file-symlink]]、[[mobile-android-exported-activity-setresult-fileprovider-grant-uri-private-file-read]]、[[mobile-android-deeplink-http-cookie-sync-dns-hijack-cookie-theft]]。
- **边界**：需要用户手势与确认弹窗；非导出组件不被隐式 Intent 命中；新版本 Android 浏览器对 intent: 的 component/extras 有限制，且系统对后台启动/隐私权限（相机等）有额外管控。

## 检测与防御

- **检测**：网页/URL 中出现 `intent:` scheme 与 `#Intent;` 标记（`action=`、`type=`、`S.` extras）；浏览器弹出“网页请求打开”确认；短信/相机等敏感 action 被浏览器进程拉起。
- **防御**：应用侧最小化导出组件（仅必要 exported，其余 `android:exported="false"`），敏感组件加权限或改用显式 Intent；对接收的 Intent 的 data/extras 做校验，不信任来源；浏览器侧限制/确认 intent: 导航与第三方 scheme；用户不随意点击陌生页面的“打开”确认。
