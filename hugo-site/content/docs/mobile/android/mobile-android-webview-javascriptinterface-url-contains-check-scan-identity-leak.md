---
id: mobile-android-webview-javascriptinterface-url-contains-check-scan-identity-leak
title: Android 扫一扫 → WebViewActivity 的 URL 校验用 loadurl.contains("***") 子串判断可绕：让 WebView 加载含白名单子串的攻击者页面，调用 @JavascriptInterface 身份接口远程读账号
type: scenario
domain: mobile
path: mobile/android
technique: webview-javascriptinterface-url-contains-check-bypass-identity-leak
tags:
- android
- webview
- javascriptinterface
- url-validation
- identity-leak
- qr-code
- mobile
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1436
  verified_at: '2026-12-20T18:50:55+08:00'
  notes: 已对照原文与图 21 核对：CaptureActivity→WebViewActivity、loadurl.contains("***") 子串校验简化代码、@JavascriptInterface 返回 k_jda/k_uid/k_unpl/k_appkey/keplerCustomerInfo 等字段与截图一致；dedup_review 复核对既有 jsbridge 窃凭证卡与 addjavascriptinterface 反射 RCE 卡，入口/桥/泄露数据确实不同（未实测）
url: /docs/mobile/android/mobile-android-webview-javascriptinterface-url-contains-check-scan-identity-leak/
draft: false
kb_aliases:
- WebView JS 接口泄露
- '@JavascriptInterface 身份'
- loadurl.contains 绕过
- 扫码 WebView 加载
- CaptureActivity
- WebViewActivity
---

## 一句话结论

App 在 `@JavascriptInterface` 里自定义了获取身份的函数（userid/token 等），WebView 加载的 URL 又没做好限制：扫一扫 `CaptureActivity` 扫到「合法」url 时会调用 `com.***.WebViewActivity` 加载，但判断只是 `if(loadurl.contains("***"))` 的子串匹配 → 攻击者构造含该子串的 URL（如把白名单串塞进 query/路径/子域）让 App 加载攻击者页面，页面 JS 调用 WebViewActivity 暴露的交互接口即可远程获取用户账号等敏感身份信息（图 21 截图里接口返回含 `k_jda`、`k_uid`、`k_unpl`、`k_appkey`、`k_appsecret`、`keplerCustomerInfo` 等字段的 JSON）。

## 原理

- Android WebView 的 `addJavascriptInterface(obj, name)` 把 Java 对象映射进页面 JS 的 window；页面能调其 `@JavascriptInterface` 方法。App 把「获取用户身份/账号」的方法暴露给 WebView，一旦页面来源可控，就等同于把账号接口开放给任意网页。
- **入口**：APP 扫一扫 `CaptureActivity` 扫描到「合法」url → 调 `com.***.WebViewActivity` 进行 url 加载。
- **校验缺陷**（原文简化代码）：

  ```java
  if (loadurl.contains("***")) {
      // 合法
  } else {
      // 不合法
  }
  ```

  用 `contains` 子串匹配而不是解析后对 scheme/host 做完整校验：任意攻击者 URL 只要带上那段白名单子串（放进 query、path 或子域都行）就通过。
- **攻击链**：把该 URL 做成二维码诱导受害者扫 → CaptureActivity 放行 → WebViewActivity 加载攻击者页面 → JS 调 `@JavascriptInterface` 身份接口 → 读出账号/令牌并外带。原文并提这类 `@JavascriptInterface` 未限制加载 url 的问题可导致「身份信息远程泄露或者远程命令执行」。

## 触发条件

- APP 用 `@JavascriptInterface` 向 WebView 暴露了身份/账号相关方法。
- 扫一扫等入口会把用户可控 URL 交给同一 WebView 加载，且校验是 `contains` 子串匹配或可绕过。
- 攻击者能诱导受害者扫自己的二维码（或让 APP 打开该 URL）。

## 利用步骤

1. 逆向/抓包找出打开 WebViewActivity 的入口（扫一扫 CaptureActivity）与校验逻辑（`contains` 白名单子串）。
2. 构造 URL：包含该白名单子串（放 query/path/子域），实际页面归攻击者。
3. 生成二维码，诱导受害者用 APP 扫一扫 → CaptureActivity 判「合法」→ WebViewActivity 加载攻击者页面。
4. 页面 JS 调用 `@JavascriptInterface` 暴露的身份接口，把结果外带（如打回攻击者服务器）。
5. 用窃取的账号/令牌登录或调用云端接口（见 IoT 身份劫持卡）。

## PoC

原文的校验逻辑简化（原文以「***」打码）：

```java
if (loadurl.contains("***")) {
    // 合法
} else {
    // 不合法
}
```

原文泄露截图（图 21）中页面 URL 形如 `http://.../mytest/WVJSSHell.html`，JS 接口返回 JSON 含：

```
'k_jda', 'k_uid': '100012...', 'k_unpl', 'k_appkey', 'k_appsecret', 'unpltype', 'keplerCustomerInfo' ...
```

说明：原文未给完整攻击 URL/JS 代码；本卡只摘录原文信息，未复现。

## 变体与关联

- 同文 WebView file 域泄露：[[mobile-android-exported-wvwebviewactivity-custom-scheme-universal-access-file-url-private-dir-leak]]
- 既有相关卡：[[mobile-android-webview-addjavascriptinterface-reflection-runtime-exec]]（addJavascriptInterface + 反射 Runtime.exec）、[[mobile-android-webview-jsbridge-arbitrary-origin-credential-theft]]（导出 Activity 无域名校验 WebView + 全局 handler 窃凭证）。
- 边界：原文未给出白名单子串的具体内容与 APP 名称（打码），也未给完整 PoC。

## 检测与防御

- URL 校验要解析出 scheme/host 做严格白名单（全等或带点界的后缀匹配），不要用 `contains` 子串匹配。
- 不向不可信来源页面暴露 `@JavascriptInterface` 身份接口；如必须，先确认 WebView 当前 URL 是可信域再用 `evaluateJavascript` 传值，并校验 origin。
- 扫一扫结果给出真实域名确认；不需要时关闭 file/universal access。
- 检测：进入 WebView 的 URL 域不在白名单、或加载后页面调用了敏感 JS 接口。
