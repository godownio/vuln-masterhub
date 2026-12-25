---
id: mobile-android-ssl-pinning-smali-check-servertrusted-remove-repack
title: 静态重打包绕过 Android 证书固定：删除 X509TrustManager.checkServerTrusted 校验 smali 后重签名抓包
type: scenario
domain: mobile
path: mobile/android
technique: android-ssl-pinning-static-smali-patch-repack
tags:
- android
- ssl-pinning
- smali
- repackage
- certificate
- mitm
- https
- apktool
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V996
  verified_at: '2026-11-21T20:13:54+08:00'
  notes: 已读全文并策略性抽读 10/24 图（其余 14 张为 JEB 搜索界面、JustTrustMe/Frida 配置截图，因图片预算未逐张读，见 verify.json）：img02/03 情况1 两方法为空无校验，img05 checkServerTrusted 用 BigInteger 比对 PUB_KEY，img06 Burp 报 certificate_unknown；重点核对 smali 修改点——img07 修改前 checkServerTrusted 含 PubKeyManager.$assertionsDisabled 与 PUB_KEY 比对分支，img08 修改后该方法仅剩 .prologue/.line 32/.line 66/:cond_5/return-void，红字标注将校验模块全部删除，与卡内 PoC 的 return-void 与删除校验逻辑一致；img09 JEB 打开重打包 APK 确认 checkServerTrusted 已空，img10 Burp 抓到 200 OK 明文流量，原文即为 AndroidKiller 反编译删 smali 后重打包安装抓包。img15 为双向认证场景中 OkHttp addInterceptor/addNetworkInterceptor 两个额外校验点（动态 Hook 变体，已被 frida 卡覆盖），img19 为 assets 下 BKS/PFX 证书库（已被 mTLS BKS 卡覆盖）。dedup 报告 recommendation=new，顶层候选为 ssl-pinning-bypass-cert-frida、repackage-signature-package-check-bypass 等 related 卡（cosine<=0.909），本卡为无 Root 静态改包路径，保留合理；卡内无 sources/文章URL/作者信息；无版本区间。未验证点：未实际重打包安装抓包；原文未展示重签名步骤，卡内按 apktool b+apksigner 标准流程给出，属合理补充。
url: /docs/mobile/android/mobile-android-ssl-pinning-smali-check-servertrusted-remove-repack/
draft: false
kb_aliases:
- 删除 checkServerTrusted
- smali 删证书校验
- AndroidKiller 重打包抓包
- APK 重签名绕过 SSL Pinning
- 静态绕过 HTTPS 证书校验
---

## 一句话结论

当 Android App 在 Java 层通过自定义 `X509TrustManager.checkServerTrusted`（或 `checkClientTrusted`）校验服务器证书、且没有额外的完整性/签名校验时，可直接反编译 APK，把该方法 smali 中的校验逻辑删掉（或改成 `return-void`）、重打包重签名后安装，App 即信任抓包工具的伪造证书，HTTPS 流量可被代理解密；该路径不需要 Root、Xposed 或 Frida。

## 原理

- Android 的证书固定可以实现在 Java 层：App 自定义 `X509TrustManager`，在 `checkServerTrusted` 中比对内置证书/公钥或直接抛异常拒绝非预期证书。代理工具的 CA 不在其信任列表时，TLS 握手被客户端中止。
- 校验逻辑完全在 APK 的 DEX/smali 中，属于可修改的客户端代码；删除该方法中的校验分支或直接 `return-void`，等价于实现一个“信任所有证书”的 TrustManager。
- 与动态 Hook（JustTrustMe/Xposed/Frida）相比，静态改包不依赖 Root 与 Hook 框架，但需要重新签名；签名变化可能触发 App 自身的完整性校验、签名校验或无法覆盖安装（需卸载原应用），且对 native 层 pinning 无效。
- 原文实测：反编译后用 AndroidKiller 定位 `checkServerTrusted` 的 smali，删除校验部分，重打包安装后设置代理成功抓到数据包。

## 触发条件

- 能获取目标 APK，且证书校验实现在 Java/Kotlin 层（`checkServerTrusted`/`checkClientTrusted` 或 OkHttp `CertificatePinner` 等可改代码路径）。
- App 未做签名/完整性校验，或校验可一并 patch；无 native 层 pinning/RASP。
- 允许重打包安装（可能需要卸载原应用，失去其数据）。

## 利用步骤

1. 用 jadx/JEB 反编译 APK，全局搜索 `checkServerTrusted`、`checkClientTrusted`、`CertificatePinner`，确认校验实现位置与是否 Java 层。
2. 用 apktool/AndroidKiller 反编译出 smali，定位对应 TrustManager 类的 `checkServerTrusted` 方法。
3. 删除方法内的证书比对/抛异常逻辑，保留合法方法签名并 `return-void`（或让方法直接返回）。
4. 重新打包、签名（apktool b + apksigner/jarsigner），安装到测试设备。
5. 设置 Burp/Charles 代理并安装其 CA，触发 App 请求，确认不再出现证书校验错误、可看到明文流量。
6. 若仍失败，检查是否存在 OkHttp `CertificatePinner`、native pinning、WebView 独立校验或签名完整性校验，按对应路径继续处理。

## PoC

```smali
# 修改前：checkServerTrusted 内进行证书链/内置证书比对，失败抛 CertificateException
# 修改后：直接返回，等价于信任所有证书
.method public checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V
    .registers 3
    return-void
.end method
```

```bash
apktool d target.apk -o target_src
# 编辑 smali 中 checkServerTrusted 方法
apktool b target_src -o target_patched.apk
apksigner sign --ks test.keystore --out target_signed.apk target_patched.apk
adb install -r target_signed.apk
```

## 变体与关联

- 变体：OkHttp `CertificatePinner.check` 也是 Java 层固定点，可在 smali 中清空其校验；WebView 的 `onReceivedSslError` 可改为 `handler.proceed()`。
- 变体：不想改包时可用 Xposed 模块（JustTrustMe/TrustMe）或 Frida 脚本动态 Hook 同一批方法；App 有额外自定义校验函数时需把这些函数一并 Hook/删除（原文在双向认证场景即扩展 JustTrustMe 源码增加两个函数的 Hook）。
- 关联：[[mobile-android-ssl-pinning-bypass-cert-frida]]（Root + 系统证书迁移 + TrustMe/objection/Frida 动态绕过）、[[mobile-android-mtls-bks-keystore-load-hex-dump-keystore-explorer]]（双向认证时还需客户端证书）。
- 边界：native 层 BoringSSL/自定义 .so 校验、签名完整性校验、加固壳会阻断本方法；改包后签名变化也可能导致 App 拒绝运行。

## 检测与防御

- 检测：APK 签名与官方不一致、`checkServerTrusted` 方法体异常（仅 return）、重打包特征；设备安装非官方签名应用。
- 防御：证书固定放到 native 层并做代码完整性校验；校验 APK 签名摘要；使用 Play Integrity/设备证明；敏感接口叠加请求签名与 mTLS。
