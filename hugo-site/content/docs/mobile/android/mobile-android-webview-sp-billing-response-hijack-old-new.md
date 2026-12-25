---
id: mobile-android-webview-sp-billing-response-hijack-old-new
title: Android 木马 WebView SP 订阅页响应劫持：拦截运营商/SP 页面资源，old→new 字段替换短信接收号码把扣费收益转向攻击者
type: scenario
domain: mobile
path: mobile/android
technique: android-webview-sp-billing-response-hijack-old-new
tags:
- android
- malware
- webview
- response-hijacking
- sp-billing
- subscription-fraud
- wap-billing
- joker
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V995
  verified_at: '2026-11-21T20:10:24+08:00'
  notes: 已对照原文与截图核对：webHijack对pay365/vodafone/DTAC域名匹配、删除btnSubmit.click()/document.cf.form.submit()、随机化screen.width/height、old_Array→new_Array替换均与反编译截图一致；4815164示例来自原文图；手法与现有JSBridge/短信拦截/SpyNote卡非同链；无sources/作者/文章ID；原文未声明受影响版本。
url: /docs/mobile/android/mobile-android-webview-sp-billing-response-hijack-old-new/
draft: false
kb_aliases:
- SP 订阅页响应劫持
- old/new 字段替换劫持
- webHijack 劫持订阅
- 订阅收益转向
- events.sp.vodafone.com 劫持
- pay365 SP 劫持
- 泰国 DTAC SP 服务劫持
- btnSubmit.click 移除
---

## 一句话结论

恶意应用在 WebView 加载运营商/SP（服务提供商）订阅页时读取并改写资源响应体：先按域名命中目标 SP 页面、删掉页面自带的自动提交脚本（`btnSubmit.click()`/`form.submit()`）并随机化 `window.screen.width/height` 等指纹，再把响应中由 C2 下发键值对 `old_Array[i] → new_Array[i]` 的字符串全部替换，使页面外观不变但短信上行号码/订阅参数变成攻击者控制的 SP 服务号——用户以为在订阅官方服务，扣费收益实际归木马作者。

## 原理

- **WebView 是可控的中间层**：宿主应用可以用 `WebViewClient.shouldInterceptRequest`（或注入 JS）拿到页面资源响应体再原样返回给渲染引擎；恶意代码在返回前对 HTML/JS 文本做字符串级改写，页面与用户看到的完全一致，只有关键字段被换掉。
- **收益转移的本质**：SP 扣费业务靠"用户发送短信到特定服务号/提交订阅参数"完成计费，计费方由页面中的号码/参数决定。把页面里的官方号码替换成攻击者向 C2 注册的 SP 号码后，用户操作（发送短信/确认订阅）依然成功，但计费对象变成攻击者的服务号，原 SP 与运营商侧看到的是另一笔合法订阅。
- **远程可变配置**：`old_Array`/`new_Array` 由 C2 实时下发，攻击者可按国家/运营商（本例针对 Vodafone、pay365、泰国 DTAC 等）配置要替换的号码与参数，并随时更换服务号，无需更新样本。
- **配套的反检测处理**（原文代码可见）：
  - 对拿到的 SP 页面文本删除 `btnSubmit.click()`（或 `document.cf.form.submit()`），阻止页面自身的自动提交/风控脚本先于注入执行，改由木马控制提交时机；
  - 把 `window.screen.width`、`window.screen.height`、`document.documentElement.clientWidth` 等替换为随机值（噪声基线约 600–1000），让页面指纹与真实设备不一致，规避 SP/运营商页面对无头环境或批量注册的检测；
  - 域名白名单式匹配（如 `http://a02.pay365.com/rm/ss0`、`https://events.sp.vodafone.com`、泰国 DTAC 相关 SP 域名），只改订阅页面，最小化对正常浏览的影响以免暴露。

## 触发条件

- 应用内嵌 WebView 展示第三方运营商/SP 订阅页（WAP 计费、OTP 订阅、短信确认类业务）。
- 恶意模块具备拦截 WebView 资源响应的能力（shouldInterceptRequest / JS 注入），且 C2 已下发 `old_Array`/`new_Array` 替换表。
- 用户设备可正常访问 SP 页面且已授予短信权限（否则短信上行无法完成扣费）。
- 本文证据来自 Joker 家族 Pioneer SMS 样本（`com.pios.pioneer.messenger.sms`，MD5 `8f3e2ae23d979adfb714cd075cefaa43`），其 `webHijack` 函数对 `events.sp.vodafone.com`、pay365、DTAC 等页面执行上述改写。

## 利用步骤

1. 恶意应用引导/自动打开目标 SP 订阅页（WebView 加载运营商授权页，代码中会等待 `idgw.vodafone.com/authorize/` 出现）。
2. 拦截该 URL 的资源响应，取得 HTML/JS 文本。
3. 按域名前缀匹配是否为可劫持的 SP 页面（pay365、Vodafone events、DTAC 等）。
4. 从响应文本中删除自动提交逻辑（`btnSubmit.click()`、`document.cf.form.submit()`），把屏幕尺寸类指纹替换为随机值。
5. 从 C2 下发的替换表中按序执行 `body = body.replace(old_Array[i], new_Array[i])`，把短信接收号码/订阅参数改为攻击者服务号。
6. 将改写后的响应交还 WebView 渲染；页面外观与流程不变，用户点击/发送短信后，短信上行与订阅计费落入攻击者的 SP 号码。
7. 木马继续用短信监听读取确认短信/PIN 回填页面，完成订阅闭环（与 JS 桥的 getPin/sendSms 能力配合）。

## PoC

无可用 PoC（恶意样本行为，原文为反编译与抓包分析，未执行样本）。可复现的核心逻辑即一行替换：

```java
for (int i = 0; i < table.length; i++) {
    body = body.replace(table.old_Array[i], table.new_Array[i]);
}
```

原文截图中被劫持页面示例：某 WAP 订阅页显示"型号 T14，发送到 4815164"，页面源码为 `sms:4815164?body=T14`——替换表即可把 `4815164` 换成攻击者号码。

## 变体与关联

- 同一家族完整链路见 [[mobile-android-joker-pioneer-sms-two-stage-dex-des-c2-ais-subscription]]；本卡聚焦其中可独立迁移的响应劫持手法。
- 与"点击劫持/覆盖攻击"的区别：不改 UI 层级，而是在渲染前改写页面文本，用户看到与操作的都是真实页面，仅计费目标被换。
- 与运营商侧 SSRF/参数篡改类漏洞的区别：本手法完全在受害设备客户端完成，SP 与运营商服务端收到的仍是格式合法的订阅请求，常规服务端校验难以察觉。
- 可迁移场景：任何"WebView 展示第三方支付/订阅/充值页面"的应用（游戏充值、会员订阅、话费代充）都可能被同构手法劫持，替换收款账号、商品 ID 或金额参数。

## 检测与防御

- **SP/运营商侧**：
  - 订阅请求与 SIM 侧 MSISDN 做绑定校验（页面号码必须与该 SIM 的运营商侧号码一致），对"页面号码与 SIM 不符"的请求拒绝计费；
  - 对 requestOtp/订阅接口做设备指纹一致性检查（UA、屏幕参数、时序），随机化屏幕尺寸可作为异常信号；
  - 订阅确认走运营商侧二次确认（USSD/短信上行由运营商发起），不信任页面侧号码参数。
- **应用/商店侧**：检测应用是否实现 `shouldInterceptRequest` 并对返回体做字符串替换；结合 C2 下发 old/new 数组的行为特征（大量 replace 调用 + 域名白名单）作为恶意样本 YARA/行为规则。
- **端侧**：监控同时具备短信权限与 WebView 资源改写的应用；对小众短信/工具类应用限制短信权限；企业 MDM 禁止动态代码加载与未知来源安装。
- **用户**：不在陌生应用内完成运营商订阅/充值；收到可疑订阅扣费短信及时向运营商申诉。
