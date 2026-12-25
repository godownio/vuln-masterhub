---
id: mobile-android-frida-sslcontext-repinning-custom-ca
title: JustTrustMe 失效时用 Frida 重钉：Hook SSLContext.init 替换 TrustManager 信任代理 CA
type: scenario
domain: mobile
path: mobile/android
technique: android-frida-sslcontext-repinning
tags:
- android
- ssl-pinning
- frida
- sslcontext
- trustmanager
- certificate
- mitm
- repinning
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1257
  verified_at: '2026-12-14T15:19:44+08:00'
  notes: 已对照原文核对：JustTrustMe 失效后用 Frida Hook SSLContext.init 以代理 CA 构造 TrustManagerFactory 替换 TrustManager 数组，脚本与原文 frida-android-repinning.js 一致，Frida 12.6.10 回显截图吻合；未执行原文 PoC，原文未给受影响版本。
url: /docs/mobile/android/mobile-android-frida-sslcontext-repinning-custom-ca/
draft: false
kb_aliases:
- frida-android-repinning.js
- Cert Pinning Bypass/Re-Pinning
- cert-der.crt
- SSLContext.init Hook
- Frida 重钉
- Universal Android SSL Pinning bypass
---

# 一句话结论

当 Xposed+JustTrustMe 无法绕过目标 App 的 SSL Pinning 时，可以换一种思路：用 Frida Hook `javax.net.ssl.SSLContext.init(KeyManager[], TrustManager[], SecureRandom)`，把 App 传入的 TrustManager 数组替换成由代理 CA（Fiddler/Burp 证书）构造的 `TrustManagerFactory`，让 App 的 TLS 栈信任抓包工具的证书，从而抓到 HTTPS 明文。

# 原理

- **JustTrustMe 的覆盖边界**：JustTrustMe 等模块通过 Hook 常见证书校验 API（TrustManager、OkHttp 等已知实现）让校验失效；当 App 使用自定义 TrustManager 或模块未覆盖的实现时，仍会因不信任 Fiddler/Burp 动态证书而拒绝握手。
- **重钉（re-pinning）而不是绕过**：不修改 App 的校验逻辑，而是在 `SSLContext.init` 被调用时劫持参数——App 本意传入自己的 TrustManager 数组，Frida 将其替换为用代理 CA 初始化的 `TrustManagerFactory.getTrustManagers()`。之后 App 的 TLS 握手按“信任 Fiddler CA”的规则校验服务端证书，代理动态证书被接受，流量可解密。
- **为什么可行**：`SSLContext.init` 是所有标准 JSSE TLS 连接初始化的必经入口（OkHttp、HttpURLConnection、Conscrypt 之上的 Java 层 SSLContext 均会调用）；在它执行前替换 TrustManager，等价于给 App 内置了一个信任代理 CA 的信任库。CA 证书从设备文件（如 `/data/local/tmp/cert-der.crt`）读入，用 `CertificateFactory` 解析、`KeyStore.setCertificateEntry` 装载、`TrustManagerFactory.init` 生成。
- **局限**：若 App 在 TrustManager 之外还有独立的证书/公钥比对（自实现 pinning 不走 SSLContext 的 TrustManager），重钉不会生效，需要定位并 Hook 具体校验函数；native 层 BoringSSL 校验同理。

# 触发条件

- 已设置好代理并安装/信任代理 CA，但目标 App 的 HTTPS 请求仍握手失败或代理看不到请求，Xposed+JustTrustMe 无法绕过。
- 设备已 root，frida-server 可运行（本文 Frida 12.6.10），App 未检测 Frida 或已隐藏。
- App 的证书校验最终走 Java `SSLContext.init` 的 TrustManager 路径（大多数标准网络库成立）。
- 需要先关闭 App 再以 spawn 方式启动，避免 Magisk Hide 等处于开启状态导致注入失败。

# 利用步骤

1. 导出 Fiddler/Burp 的 CA 证书，重命名为 `cert-der.crt`（DER 格式），`adb push` 到 `/data/local/tmp/`。
2. `adb push` frida-server 到 `/data/local/tmp` 并启动；PC 端与设备端 Frida 版本保持一致。
3. 编写 Frida 脚本：`Java.perform` 中读取 CA 文件 → `CertificateFactory.generateCertificate` → `KeyStore.getInstance(KeyStore.getDefaultType())` + `setCertificateEntry` → `TrustManagerFactory.init(keyStore)`；Hook `SSLContext.init` 的 `([Ljavax.net.ssl.KeyManager;, [Ljavax.net.ssl.TrustManager;, java.security.SecureRandom)` 重载，在实现里调用原方法时把第二个参数替换为 `tmf.getTrustManagers()`。
4. 关闭目标 App，执行 `frida -U -f <包名> -l frida-android-repinning.js --no-pause`（或 spawn 后 `%resume`），观察日志出现 “SSLContext initialized with our custom TrustManager”。
5. 在 App 内触发网络请求，Fiddler/Burp 中应能看到 HTTPS 明文；若仍失败，说明存在 TrustManager 之外的自定义 pinning，转去定位具体校验函数。

# PoC

```javascript
// frida-android-repinning.js 核心逻辑
setTimeout(function () {
  Java.perform(function () {
    var CertificateFactory = Java.use("java.security.cert.CertificateFactory");
    var FileInputStream = Java.use("java.io.FileInputStream");
    var BufferedInputStream = Java.use("java.io.BufferedInputStream");
    var KeyStore = Java.use("java.security.KeyStore");
    var TrustManagerFactory = Java.use("javax.net.ssl.TrustManagerFactory");
    var SSLContext = Java.use("javax.net.ssl.SSLContext");

    var cf = CertificateFactory.getInstance("X.509");
    var ca = cf.generateCertificate(BufferedInputStream.$new(FileInputStream.$new("/data/local/tmp/cert-der.crt")));
    var keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
    keyStore.load(null, null);
    keyStore.setCertificateEntry("ca", ca);
    var tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    tmf.init(keyStore);

    var init = SSLContext.init.overload(
      "[Ljavax.net.ssl.KeyManager;", "[Ljavax.net.ssl.TrustManager;", "java.security.SecureRandom");
    init.implementation = function (a, b, c) {
      init.call(this, a, tmf.getTrustManagers(), c); // 用信任代理 CA 的 TrustManager 替换原数组
    };
  });
}, 0);
```

```bash
adb push cert-der.crt /data/local/tmp/cert-der.crt
frida -U -f <包名> -l frida-android-repinning.js --no-pause
```

# 变体与关联

- 变体：Hook 具体校验点而非重钉——OkHttp `CertificatePinner.check`、Conscrypt `TrustManagerImpl.verifyChain`、自定义 `X509TrustManager.checkServerTrusted`，见 [[mobile-android-ssl-pinning-bypass-cert-frida]]。
- 变体：系统证书注入（把代理 CA 写进 `/system/etc/security/cacerts`）或 MoveCertificate/AlwaysTrustUserCerts 模块，让 App 默认信任代理 CA；与重钉互补。
- 变体：App 自带 CA 做双向认证时，仅重钉不够，需要提取客户端证书（见 mTLS 系列卡）。
- 关联：[[mobile-android-ssl-pinning-smali-check-servertrusted-remove-repack]]（静态改包移除校验）、[[mobile-android-ssl-pinning-downgrade-version-check-rewrite]]（降级/版本判断绕过）。
- 边界：native 层 pinning、TrustManager 之外的自实现比对、Frida 检测/反调试会使重钉失效。

# 检测与防御

- 客户端：在 TrustManager 之外增加独立的证书/公钥固定校验（不依赖 `SSLContext.init` 传入的 TrustManager），关键逻辑下沉 native；检测 Frida、root、Magisk Hide 与系统证书变更。
- 服务端：启用证书透明/公钥固定校验客户端行为，结合设备完整性/Play Integrity 与请求签名，降低中间人抓包价值。
- 检测特征：`SSLContext.init` 被 Hook 的 Frida 痕迹；设备上 frida-server 进程/端口；代理 CA 指纹出现在 TLS 握手中。
