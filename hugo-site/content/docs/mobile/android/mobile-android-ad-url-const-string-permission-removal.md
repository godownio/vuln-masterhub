---
id: mobile-android-ad-url-const-string-permission-removal
title: Android 远程广告去除：抓包定位广告接口后改 smali URL 常量（同步 .locals）或移除 ACCESS_WIFI_STATE/ACCESS_NETWORK_STATE 权限
type: scenario
domain: mobile
path: mobile/android
technique: android-remote-ad-url-smali-permission-disable
tags:
- android
- apk
- smali
- repack
- ad-removal
- traffic-analysis
- reverse
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V898
  verified_at: '2026-11-17T10:19:13+08:00'
  notes: 已对照原文与 17 张截图核对：图09 Fiddler 广告请求 Newfeatureview/getfeatureview、图10 AndroidKiller 搜索 Newfeatureview 并全部替换 127.0.0.1、图11 Manifest 第17/18行 ACCESS_WIFI_STATE/ACCESS_NETWORK_STATE 箭头标注、图12 广告消失、图07 adb connect 127.0.0.1:21503 均与卡片一致；smali .locals 8->7 与 const-string 注释写法与原文一致。dedup 与其它去广告卡（Fragment return-void、splash 布尔门、控件边界反转、Frida 伪造点击等）判 new 成立。未设置 affected_versions（原文无版本区间）。
url: /docs/mobile/android/mobile-android-ad-url-const-string-permission-removal/
draft: false
kb_aliases:
- 去广告 smali 改 URL
- const-string 注释 .locals 同步
- 删除网络权限去广告
- AndroidKiller 去广告
- Newfeatureview 广告接口
---

## 一句话结论

广告由服务端接口下发的 App，可先抓包拿到广告请求域名/路径关键字（如 `Newfeatureview`），在 AndroidKiller/Jadx 中全局搜索定位 smali 里的 `const-string` URL：注释该行时必须同步把方法头 `.locals N` 减 1，才能正常回编译运行；或直接把 URL 改为 `127.0.0.1` 保持寄存器数不变。另一条更轻的路径是只从 AndroidManifest.xml 删除 `ACCESS_WIFI_STATE`/`ACCESS_NETWORK_STATE` 权限（保留 `INTERNET`），让广告 SDK 加载失败而不影响 App 启动。

## 原理

- **广告内容在服务端**：App 启动/进入页面时向固定接口请求广告配置，服务端返回 JSON 与若干 PNG 图片地址；本地不含广告素材，因此不能靠删资源文件去广告，只能切断这条请求链。
- **抓包定位关键字**：用 Fiddler/Charles 代理模拟器流量，观察到请求 `http://Newfeatureview.xxxxx.com/featureview/gettime/` 一类广告接口；域名/路径中的独特关键字（`Newfeatureview`）可直接作为反编译工程的全局搜索词。
- **smali 常量修改**：AndroidKiller/Jadx 搜索命中 `const-string v4, "http://Newfeatureview..."`，该指令把广告 URL 存入寄存器供后续请求方法使用。
  - **注释法**：在 smali 中用 `#` 注释掉 `const-string` 行后，方法内实际引用与需要的寄存器数量减少；Dalvik 会按方法头 `.locals N` 校验寄存器配额，必须把 `.locals 8` 同步改为 `.locals 7`，否则回编译后运行时寄存器数不一致导致逻辑错误或崩溃。
  - **改地址法**：不注释而是把 URL 改成 `127.0.0.1`，寄存器数量不变、无需改 `.locals`；App 请求本机失败、拿不到 JSON，广告自然不展示。
- **权限移除法**：AndroidManifest.xml 中与网络相关的权限有 `INTERNET`（完全网络访问）、`ACCESS_WIFI_STATE`（WiFi 网卡信息）、`ACCESS_NETWORK_STATE`（网络状态信息）；删除后两者使广告 SDK 的网络状态判断/加载失败，而保留 `INTERNET` 避免 App 自身联网功能（以及启动流程）崩溃。
- **生效环节**：AndroidKiller 反编译 → 修改 smali/Manifest → 回编译 → 重新签名 → 安装到模拟器（adb connect 绑定，见下）；或直接安装仅改过 Manifest 的包。

## 触发条件

- 目标 APK 未加固、无签名/完整性自校验（可直接回编译重签）。
- 有可用的反编译回编译工具（AndroidKiller/apktool）与模拟器/真机调试环境，广告流量可被代理抓取。
- 广告逻辑依赖远程接口或网络状态权限（不走本地缓存兜底）。

## 利用步骤

1. 模拟器（如逍遥）与 Fiddler 配置代理，打开 App 抓包，记录广告请求 URL 与响应（JSON + PNG 地址）。
2. AndroidKiller 打开 APK，绑定模拟器（`adb connect 127.0.0.1:<模拟器端口>`），用 `AndroidManifest.xml` 确认主 Activity。
3. 用广告 URL 中的关键字（如 `Newfeatureview`）在工程中全局搜索，定位 smali 中 `const-string` 行及其所在方法。
4. 修改方式二选一：
   - 注释 `const-string` 并把方法头 `.locals` 减 1；
   - 或把 URL 字符串替换为 `http://127.0.0.1/...`（原文实际操作直接用 AndroidKiller 的「全局搜索 + 全部替换」，把命中关键字的多处域名一次性替换为 `127.0.0.1`，原件如 `DFeatureGamesFactoryS2.smali`、`Platform$1.smali`、`DGlobalParams.smali` 中均存在该常量）。
5. 回编译、重签名、安装；或者不改代码，只在 `AndroidManifest.xml` 删除 `ACCESS_WIFI_STATE`、`ACCESS_NETWORK_STATE` 两个权限（保留 `INTERNET`）后重打包安装。
6. 打开 App 验证广告消失、其它功能正常。

## PoC

改前：

```smali
.method public run()V
    .locals 8
    .prologue
    .line 292
    const-string v4, "http://Newfeatureview.xxxxx.com/featureview/gettime/"
    const/4 v5, 0x0
```

注释常量并同步寄存器数：

```smali
.method public run()V
    .locals 7
    .prologue
    .line 292
    #const-string v4, "http://Newfeatureview.xxxxx.com/featureview/gettime/"
    const/4 v5, 0x0
```

或改地址（保持 `.locals 8` 不变）：

```smali
    const-string v4, "http://127.0.0.1/featureview/gettime/"
```

权限移除（AndroidManifest.xml，删除后两项）：

```xml
<uses-permission android:name="android.permission.INTERNET"/>
<!-- 删除：
<uses-permission android:name="android.permission.ACCESS_WIFI_STATE"/>
<uses-permission android:name="android.permission.ACCESS_NETWORK_STATE"/>
-->
```

## 变体与关联

- 其它去广告形态：广告弹窗是 Fragment 时给 `onViewCreated/onCreate` 插 `return-void`，见 [[mobile-android-apk-ad-fragment-return-void-disable]]；按钮边界判断反转跳过见 [[mobile-android-ad-activity-bounds-check-invert-skip]]；Frida 伪造点击跳过开屏广告见 [[mobile-android-objection-method-trace-frida-forged-motionevent-splash-ad-skip]]。
- 同一「smali 改 URL 常量」手法也可用于修改统计上报、版本更新、授权校验等远程端点，属于通用的客户端逻辑篡改。
- `.locals` 同步规则适用于所有删除/新增指令导致寄存器引用数量变化的 smali 修改，是回编译不崩的关键细节。

## 检测与防御

- 检测（对 App 开发者）：APK 签名/完整性校验可发现重打包；服务端可检测广告请求缺失/异常来源；客户端可对 Manifest 权限与关键 smali 做校验。
- 防御：加固与签名校验；广告配置增加本地兜底与容错（避免权限缺失直接崩）；关键逻辑放服务端；权限最小化本身不构成防护，但对依赖网络状态的 SDK 删除权限即失效，应支持优雅降级。
- 说明：本场景为客户端改造/去广告，severity 低，不涉及服务端漏洞。
