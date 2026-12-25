---
id: mobile-android-flutter-ssl-pinning-plugin-checkconnexion-hook
title: Flutter ssl_pinning_plugin 证书固定绕过：Frida hook Java 插件 checkConnexion 恒返回 true
type: scenario
domain: mobile
path: mobile/android
technique: flutter-ssl-pinning-plugin-java-hook-bypass
tags:
- android
- flutter
- ssl-pinning
- frida
- java-hook
- plugin
- traffic
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1277
  verified_at: '2026-12-14T23:53:12+08:00'
  notes: 已对照原文与 8 张图片核对：Flutter 用 ssl_pinning_plugin 时 Dart 调 SslPinningPlugin.check，Frida Java.use hook com.macif.plugin.sslpinningplugin.SslPinningPlugin.checkConnexion 恒返回 true 即绕过；原文该段无独立成功截图故 confidence medium 合适；原文未标注受影响版本，无 affected_versions；libflutter session_verify_cert_chain hook 等其余段落已由既有卡覆盖（dedup=1 为自身匹配，余为 related/new）
url: /docs/mobile/android/mobile-android-flutter-ssl-pinning-plugin-checkconnexion-hook/
draft: false
kb_aliases:
- ssl_pinning_plugin 绕过
- checkConnexion hook
- macif sslpinningplugin
- Flutter SSL Pinning 插件
- SslPinningPlugin.check
- Flutter 插件 pinning 绕过
---

## 一句话结论

Flutter 应用若用 `ssl_pinning_plugin` 做证书固定（Dart 侧调用 `SslPinningPlugin.check(serverURL, ..., allowedSHAFingerprints)`），其校验与指纹比对实际在 Java 插件类里完成；用 Frida hook `com.macif.plugin.sslpinningplugin.SslPinningPlugin.checkConnexion` 恒返回 `true`，Dart 侧就会认为 pinning 通过、继续业务请求，配合代理即可抓包。

## 原理

- **插件分工**：`ssl_pinning_plugin` 的 Dart API 只负责把 serverURL、header、SHA 算法与允许的指纹列表传给 Java 插件；Java 类 `SslPinningPlugin` 内部发起 HTTPS 连接、取证书并比对指纹（`checkConnexion`），把布尔结果回传给 Dart。Dart 侧据此决定继续业务请求还是 `abortWithError`。
- **为什么 hook 有效**：信任判定完全依赖这个 Java 方法的返回值，且该方法在应用进程内、可由 Frida 替换实现；返回 `true` 后，Dart 侧不再看到任何失败，业务请求走正常通道，代理证书校验是否“真的通过”已无关紧要。
- **与 libflutter 内置校验的区别**：Flutter 网络栈自身的 BoringSSL 证书链校验（`session_verify_cert_chain`）在 native 层，系统 CA 与 Java 层信任设置影响不到它；而 `ssl_pinning_plugin` 是额外的应用层 pinning，两者需要分别绕过。若应用用 `SecurityContext` 加载自定义受信根（如把 Burp 证书作为唯一根），底层仍走 BoringSSL，同一 native hook 也能覆盖。
- **代理前提**：Flutter/Dart 默认不支持系统代理，黑盒下需用 ProxyDroid/iptables 透明转发把流量导到 Burp；这属于流量可达性，与 pinning 绕过是两件事。

## 触发条件

- 目标为 Flutter 应用，集成 `ssl_pinning_plugin`（或包含同名 Java 类 `com.macif.plugin.sslpinningplugin.SslPinningPlugin`），并在登录/关键请求前调用 `SslPinningPlugin.check`。
- 测试设备已 root（或可注入），能运行 Frida 并附加目标进程（spawn 模式更稳，可赶在 Dart 初始化前装 hook）。
- 应用除该插件外没有更强的 native/Dart 层 pinning，或可另行绕过。
- 已解决 Flutter 的代理问题（ProxyDroid/iptables/透明代理）。

## 利用步骤

1. jadx 反编译 APK，搜索 `sslpinningplugin`、`SslPinningPlugin`、`checkConnexion`，确认插件类名/包名与 Dart 侧调用点。
2. 准备 Frida 脚本，`Java.perform` 中 hook `SslPinningPlugin.checkConnexion` 的 `implementation` 恒返回 `true`。
3. `frida -U -f <包名> -l script.js --no-pause`（或 attach 已运行进程）后操作应用。
4. 用 ProxyDroid/iptables 把流量导向 Burp，重放触发请求，观察明文流量是否出现；若仍失败，排查 SecurityContext 自定义根或其它 pinning。
5. 若同时存在 libflutter 内置校验，追加 `session_verify_cert_chain` 的 native hook（见关联卡）。

## PoC

```javascript
Java.perform(function () {
  var P = Java.use("com.macif.plugin.sslpinningplugin.SslPinningPlugin");
  P.checkConnexion.implementation = function () {
    console.log("Disabled SslPinningPlugin");
    return true;
  };
});
```

说明：原文脚本即 hook `checkConnexion` 返回 true；插件类/方法名若被混淆，按字符串 `checkConnexion` 或插件包名定位等价方法。原文未给出该段独立的成功截图（libflutter hook 段有抓包截图），故 confidence 记为 medium。

## 变体与关联

- **native 层变体**：Flutter 内置 BoringSSL 证书链校验需 hook `libflutter.so` 的 `session_verify_cert_chain`（返回值改 1），完整流程（含 blutter 恢复符号、RSA/AES 流量解密）见 [[mobile-android-flutter-ssl-unpin-rsa-aes-traffic-decrypt]]；`SecurityContext` 自定义受信根同样落在该 native 校验上，可被同一 hook 覆盖。
- **通用 pinning 变体**：OkHttp `CertificatePinner`、Conscrypt `TrustManagerImpl` 等 Java 层 pinning 可用 objection/TrustMe/自定义 Frida 脚本处理，见 [[mobile-android-ssl-pinning-bypass-cert-frida]]。
- **代理前提**：Flutter 忽略系统代理时的透明转发/代理检测对抗见 [[mobile-android-app-proxy-vpn-detection-bypass-transparent-proxy]]。
- **边界**：应用未使用该插件、把校验下沉到 Dart/native、类名混淆且无稳定特征、或加入 Frida 检测/完整性校验时，此法不成立或需配合其它绕过。

## 检测与防御

- **加固**：不要把 pinning 只放在 Java 插件层的布尔返回上；关键校验尽量下沉到 native/Dart 并做完整性校验，避免单一方法被 hook 即失效。
- **检测（防御方）**：监控 Frida/Xposed 注入、Java 方法实现被替换（ART 方法入口校验）、应用进程异常模块加载；对 pinning 结果做二次校验（如服务端下发挑战、双向 TLS）。
- **测试侧注意**：先确认插件版本与类名；hook 后仍需解决 Flutter 代理问题；若 pinning 同时存在于多层的，逐层验证而非只 hook 一处。
