---
id: mobile-android-clickfraud-fake-ios-ua-zero-size-window-ad-click
title: Android 点击欺诈：C2 下发伪造 iPhone 机型与 UA 的广告配置，0 宽 0 高透明 WindowManager 窗口藏广告并模拟点击
type: scenario
domain: mobile
path: mobile/android
technique: android-clickfraud-spoofed-device-ua-zero-size-overlay-click
tags:
- android
- malware
- adware
- clickfraud
- ad-fraud
- user-agent-spoof
- device-spoof
- windowmanager
- overlay
- hidden-window
- ios-impersonation
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1388
  verified_at: '2026-12-19T16:53:54+08:00'
  notes: 已对照原文 content.md 核对：C2 登录后拉取伪造 iOS 身份(ua/model/make/pkg/app_name 示例)、向 ads.mobbt.com/m/ad 发广告请求、mpb 模块以 0 宽 0 高透明 LinearLayout + WindowManager.addView 藏广告并模拟点击，均与原文及反编译片段一致；每 80 秒取配置、耗电副作用等描述一致；原文为样本分析无受影响版本未设；测试环境仅 3 分钟恢复等未在此卡；dedup 候选均为非同链 new。
url: /docs/mobile/android/mobile-android-clickfraud-fake-ios-ua-zero-size-window-ad-click/
draft: false
kb_aliases:
- Android 点击欺诈
- clickfraud 广告欺诈
- 0×0 透明窗口广告
- WindowManager 0 宽 0 高
- 伪造 iPhone UA 广告请求
- 伪装 iOS 设备刷广告
- 隐藏窗口模拟广告点击
---

## 一句话结论

恶意 Android 应用向 C2 拉取广告配置，拿到伪造的 iPhone/iOS 机型、包名与 User-Agent（如 `model=iPhone`、`make=Apple`、`pkg=com.takatrip.ios`、Safari 风格 UA），以高回报的 iOS 应用名义向广告接口发请求；同时用 `WindowManager.addView` 挂一个宽高为 0、背景透明的 `LinearLayout` 容器承载广告视图，取回响应中的广告链接后模拟点击——用户看不到广告也感知不到点击，应用却持续从广告网络套取收入。

## 原理

- **为什么要伪装 iOS**：苹果设备的广告商付费更高，Android 应用伪装成苹果设备（机型、应用包名、UA）能让广告网络按 iOS 流量计价、索取更高回报；在广告请求的 HTTP 头/参数里伪造 `ua`、`model`、`make`、`pkg`、`app_name` 后，流量看起来像来自真实 iPhone 用户，还能降低被风控识别的概率。
- **配置由 C2 下发**：应用先向 `act.mobbt.com/actions/mb/view` 发 GET，拿到 JSON 形式的广告参数（原文示例：`"ua":"Mozilla/5.0 (iPhone; CPU iPhone OS 11_2_6 like Mac OS X) AppleWebKit/604.5.6 (KHTML, like Gecko) Mobile/15D100"`、`"model":"iPhone"`、`"make":"Apple"`、`"pkg":"com.takatrip.ios"`、`"app_name":"Takatrip"`）；随后带着这些伪造身份向 `ads.mobbt.com/m/ad` 发请求。C2 可随机切换机型与被冒充的应用，伪造范围覆盖 iPhone 5 至 8 Plus 与 249 种 Android 机型。
- **0×0 透明窗口藏广告**：下载的广告视图被放进一个 `LinearLayout` 容器，`LayoutParams` 的 `width=0`、`height=0`、背景色为 0（全透明）：
  ```java
  v0.width = 0;
  v0.height = 0;
  this.containerView = new LinearLayout(this.ctx);
  this.containerView.setLayoutParams(new RelativeLayout.LayoutParams(-1, -1));
  this.containerView.setBackgroundColor(0);
  this.containerView.addView(arg8);
  if (this.windowManager == null) this.windowManager = this.ctx.getSystemService("window");
  if (this.windowManager == null) return;
  this.windowManager.addView(this.containerView, v0);
  ```
  窗口尺寸为 0 且透明，用户完全不可见；随后代码「从响应中检索链接，并使用此代码模拟点击操作」，无需用户操作、不管用户是否正在使用该应用，都会按 C2 的节奏（原文观测每 80 秒取一次广告配置）后台反复点击。
- **用户侧副作用**：唯一可感知影响是耗电加快，用户不会把它和恶意行为联系起来，应用在应用商店几乎没有差评。

## 触发条件

- 用户安装并启动该应用（或开机后由 BOOT_COMPLETED/SyncAdapter 拉起），设备联网。
- C2 与广告接口可达（原文 IOC：`sdk.mobbt.com`、`act.mobbt.com`、`ads.mobbt.com`）。
- 应用具备 `INTERNET` 与悬浮窗权限（`SYSTEM_ALERT_WINDOW` 或相同效果的系统窗口权限，视 Android 版本）。
- 广告网络按 UA/机型字段计价且未对 iOS 标识与 Android 真实设备做交叉校验。

## 利用步骤

1. 应用首次启动向 C2 登录（`sdk.mobbt.com/auth/sdk/login`）拿 sdk 列表，再按 `parameters: fetch` 的指引向 `act.mobbt.com/actions/mb/view` 取广告配置 JSON（含伪造 UA/机型/包名）。
2. 用取到的 UA、`model`、`make`、`pkg`、`app_name` 组装广告请求，发往 `ads.mobbt.com/m/ad`。
3. 解析广告响应，拿到广告视图与落地链接；把视图塞进 0×0 透明 `LinearLayout`，`WindowManager.addView` 挂到窗口上（见 PoC）。
4. 触发广告页加载后模拟点击链接；继续按 C2 周期（80 秒级别）重复取配置、重复点击。
5. 通过 C2 切换伪造的机型/应用与请求时机，摊薄单设备异常特征。

## PoC

C2 下发的伪造身份（原文示例）：

```json
{
  "ua": "Mozilla/5.0 (iPhone; CPU iPhone OS 11_2_6 like Mac OS X) AppleWebKit/604.5.6 (KHTML, like Gecko) Mobile/15D100",
  "model": "iPhone",
  "make": "Apple",
  "pkg": "com.takatrip.ios",
  "app_name": "Takatrip"
}
```

隐藏广告窗口的关键代码（反编译片段）：

```java
v0.width = 0;
v0.height = 0;
this.containerView = new LinearLayout(this.ctx);
this.containerView.setLayoutParams(new RelativeLayout.LayoutParams(-1, -1));
this.containerView.setBackgroundColor(0);
this.containerView.addView(arg8);
this.windowManager = this.ctx.getSystemService("window");
this.windowManager.addView(this.containerView, v0);
```

## 变体与关联

- C2 下发模块（`libpath`/class/method/`parameters`）+ DexClassLoader 反射执行见 [[mobile-android-c2-sdk-module-dexclassloader-reflection-invoke]]；SyncAdapter 周期拉活见 [[mobile-android-syncadapter-periodic-sync-force-stop-revive]]。
- 其他 Android 广告/变现滥用类卡片：[[mobile-android-bandwidth-monetizer-sdk-residential-proxy]]（把设备变成住宅代理）、[[mobile-android-joker-pioneer-sms-two-stage-dex-des-c2-ais-subscription]]（SP 订阅扣费诈骗）——同为“以正常应用外壳换取灰色收益”的变现型恶意软件，但手法不同。
- 边界：无悬浮窗权限或 Android 版本限制后台弹窗时，0×0 窗口可能创建失败；广告网络识别伪造 UA/机型（如与 Android 系统字段矛盾）后请求被拒；C2/广告域名被下架后失效。

## 检测与防御

- 网络侧：Android 设备却出现 iOS UA/iPhone 机型字段的广告请求；同一设备短时间内大量 ad 请求；IOC 域名 `sdk.mobbt.com`、`act.mobbt.com`、`ads.mobbt.com` 的 DNS/HTTP 记录。
- 应用商店/静态扫描：Android 应用内出现 `width = 0; height = 0` 的 `WindowManager.addView`、`getSystemService("window")`、硬编码 iPhone UA、`/m/ad` 类广告路径与 C2 JSON 解析。
- 用户/企业侧：关闭应用的悬浮窗权限、限制后台网络与自启；MDM 黑名单这些包名与域名；卸载来源不明的下载量异常应用。
