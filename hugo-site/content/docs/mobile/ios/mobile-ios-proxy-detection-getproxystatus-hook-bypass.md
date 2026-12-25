---
id: mobile-ios-proxy-detection-getproxystatus-hook-bypass
title: iOS App 用 CFNetworkCopySystemProxySettings/getProxyStatus 检测系统代理导致抓包无流量：IDA 定位后 Hook 返回 NO 绕过
type: scenario
domain: mobile
path: mobile/ios
technique: ios-proxy-detection-getproxystatus-hook-bypass
tags:
- ios
- proxy-detection
- hook
- frida
- monkeydev
- reverse-engineering
- pentest
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1233
  verified_at: '2026-12-14T08:37:24+08:00'
  notes: 已对照原文全文与3张图核对；getProxyStatus/CFNetworkCopySystemProxySettings 代理检测、企业签名砸壳重签、copyItemAtPath destination path is nil 闪退（图01/02）、hook getProxyStatus 返回 NO 并空实现崩溃方法均与原文一致；移除与原文无关的 ssl-pinning 标签；原文无产品版本，affected_versions 未填正确
url: /docs/mobile/ios/mobile-ios-proxy-detection-getproxystatus-hook-bypass/
draft: false
kb_aliases:
- iOS 代理检测绕过
- getProxyStatus hook
- CFNetworkCopySystemProxySettings
- 抓包无流量
- MonkeyDev hook 代理检测
- frida-ios-dump 重打包
---

## 一句话结论

iOS App 通过 `CFNetworkCopySystemProxySettings()`（通常封装为 `getProxyStatus` 方法）检测系统代理，检测到代理就拒绝与服务端通讯（登录报「网络请求错误」、Burp 无任何数据包）；在 ipa 可执行文件中用 IDA 搜索 `proxy` 定位该方法后，用 MonkeyDev/Cycript hook 让它返回 `NO`（重打包闪退时同时把引发崩溃的函数 hook 成空实现），即可正常抓包渗透。

## 原理

- `CFNetworkCopySystemProxySettings()` 返回系统代理配置字典；App 判断其非空/代理开关为真即认为处于代理环境，主动断开或不发送业务请求，导致抓包工具看不到流量。
- `getProxyStatus` 只是对上述 API 的封装（IDA 中可见 `CFNetworkCopySystemProxySettings` 调用），hook 其返回值即改变检测结论，App 恢复通讯。
- 企业签名的 App 无法直接重签，需先用 `frida-ios-dump` 砸壳导出未签名 ipa，再用 MonkeyDev 自签名运行；重打包后若因文件拷贝参数为空闪退（`NSFileManager copyItemAtPath:toPath:options:error: destination path is nil`），把对应 `saveXXXPath` 方法 hook 成空函数即可绕过该崩溃。

## 触发条件

- App 使用 `CFNetworkCopySystemProxySettings` 或类似 API（如读取 `CFNetwork` 代理设置）检测系统代理。
- 测试者可对 ipa 砸壳重签（MonkeyDev）或在越狱设备上注入（Cycript/Frida）；App 未部署越狱/Frida 检测或可被绕过。
- 需要抓包的接口走 HTTPS 且 App 未做证书绑定，或已同时绕过 SSL Pinning。

## 利用步骤

1. 手机设置系统代理后抓包：App 登录提示网络错误、Burp 无请求，判断存在代理检测。
2. 提取 ipa 可执行文件，IDA `Functions window` 搜索 `proxy`，定位 `getProxyStatus`，确认内部调用 `CFNetworkCopySystemProxySettings`。
3. 企业签名 App：`frida-ios-dump` 砸壳 → MonkeyDev 新建项目自签名运行。
4. 若自签名后闪退：用 Xcode 日志/控制台定位异常（如 `copyItemAtPath ... destination path is nil`），IDA Strings 搜 `copyItemAtPath`、回溯调用方法，确认是重打包导致参数为 nil。
5. Hook 代理检测函数返回 `NO`，并把崩溃方法 hook 为空实现：

```objc
CHOptimizedMethod0(self, BOOL, XXXXManager, getProxyStatus) {
    return NO;
}
CHOptimizedMethod2(self, void, XXXManager, saveXXXPath, NSString *, arg1, toFile, NSString *, arg2) {
}
CHConstructor {
    CHLoadLateClass(XXXXManager);
    CHClassHook0(XXXXManager, getProxyStatus);
    CHLoadLateClass(XXXManager);
    CHClassHook2(XXXManager, saveXXXPath, toFile);
}
```

6. 重新运行 App，即可正常抓包与开展后续渗透测试。

## 变体与关联

- Android 侧同类检测（`System.getProperty("http.proxyHost")`、隐藏代理/VPN 弹窗）已有透明代理与属性 hook 绕过卡；iOS 侧本卡针对 `CFNetworkCopySystemProxySettings`。
- 代理抓包后若 App 做证书绑定，需另行绕过 SSL Pinning；已有 iOS 代理脚本改响应卡属于抓包成功后的响应篡改场景，与本卡的「先让流量出现」互补。
- 不想重打包时，可在越狱设备用 Frida attach 直接 hook 返回 `NO`，但需先过越狱/Frida 检测。

## 检测与防御

- App 侧：代理检测之外叠加越狱/Frida 检测、证书绑定与完整性校验；避免仅依赖系统代理开关这一单点判断。
- 测试侧替代路径：改用透明代理/网络层转发（不设置系统代理）绕过检测，避免与 hook 对抗。
- 防御检测：监控 `CFNetworkCopySystemProxySettings` 被 hook 的特征（inline hook、Frida 线程）属于对抗检测范畴，需结合加固方案。
