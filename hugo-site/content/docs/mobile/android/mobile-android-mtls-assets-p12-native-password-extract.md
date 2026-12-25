---
id: mobile-android-mtls-assets-p12-native-password-extract
title: Android mTLS 静态客户端证书提取：APK assets 内置 p12 + 逆向 native getStorePassword 取口令导入代理
type: scenario
domain: mobile
path: mobile/android
technique: android-mtls-static-p12-native-password-extract
tags:
- android
- mtls
- ssl
- client-certificate
- p12
- native
- reverse
- gda
- ida
- burp
- fiddler
- traffic-analysis
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1257
  verified_at: '2026-12-14T15:19:40+08:00'
  notes: 已对照原文核对：mTLS 400 No required SSL certificate was sent、assets 下 client.p12、GDA 定位 PKCS12 load 口令链、IDA getStorePassword 分支取口令、Fiddler .cer 转换与 Burp Client SSL Certificate 导入后 400 变 200，与原文步骤及截图一致；未执行原文 PoC，原文未给受影响版本。
url: /docs/mobile/android/mobile-android-mtls-assets-p12-native-password-extract/
draft: false
kb_aliases:
- 400 No required SSL certificate was sent
- APK 内置客户端证书
- client.p12 口令逆向
- getStorePassword
- Fiddler ClientCertificate.cer
- Burp Client SSL Certificate
- 双向认证抓包
---

# 一句话结论

代理抓包时 HTTPS 请求返回 `400 No required SSL certificate was sent`，说明服务端要求客户端证书（mTLS）；若 APK 的 `assets/` 或 `res/raw/` 内直接带有 `client.p12/.pfx`，先反编译定位 `KeyStore.getInstance("PKCS12")` + `load(...)` 的口令参数，再顺着 Java 封装方法追到 native 函数（如 `getStorePassword`）从 .so 中还原口令，最后把 p12 作为客户端证书导入 Fiddler/Burp，即可完成双向认证抓包、把 400 变为 200 明文。

# 原理

- **mTLS 与 400**：单向 TLS 只校验服务端证书；mTLS 在握手时还要求客户端出示证书并由服务端校验。代理工具只有自签 CA，没有 App 的客户端证书/私钥，nginx 等服务端直接返回 `400 No required SSL certificate was sent`。此时 JustTrustMe/TrustMe 等 pinning 绕过模块无效——它们解决的是“客户端不信任代理 CA”，不提供客户端证书。
- **证书放在 APK 资源里**：App 发起 mTLS 需要自带客户端证书与私钥，常见做法是打包成 PKCS#12（`.p12/.pfx`，内含私钥+证书链）放在 `assets/` 或 `res/raw/`，运行时读出并 `KeyStore.load(stream, password)`。解包 APK 即可看到证书文件；本文目标同时存在 `client.crt/client.csr/client.key/client.p12`。
- **口令为什么在 native**：Java 层加载代码通常只是透传口令（如 `KeyStore.load(assetStream, Auto_getValue().a(...))`），真正的口令由 native 方法按渠道/AppId 分支返回（本例 `Null_getStorePassword` → `Java_<pkg>_SoulNetworkSDK_getStorePassword`），.so 中通过 `System.loadLibrary` 加载。这样即使拿到 p12 文件，没有口令也解不出私钥；反过来，JNI 导出函数名与 Java native 方法一一对应，IDA 搜 `getStorePassword` 字符串即可定位伪代码并读出口令分支。
- **p12 导入代理即完成握手**：p12 含客户端私钥与证书链，代理在 TLS 握手时将其发给服务端，服务端校验通过后放行，代理随后用自签 CA 与 App 通信，实现解密。Fiddler 只接受 `.cer`（PEM/DER）格式，需要 `openssl pkcs12` 先转 PEM 再用 `openssl x509 -outform der` 转 DER；Burp 直接支持 PKCS#12 + 口令。
- **边界**：若私钥存放在 AndroidKeyStore/TEE 且不可导出，或 assets 里的证书是诱饵（真实材料由 native 运行时生成），静态提取会失败，需改用运行时 Hook 方案（r0capture / Hook KeyStore.load / conscrypt native 提取）。

# 触发条件

- 代理下目标接口返回 `400 No required SSL certificate was sent`（或 TLS 握手提示客户端证书缺失），且各类 pinning 绕过模块均无效。
- APK 未加固或已脱壳，`assets/`、`res/raw/` 下能直接看到 `.p12/.pfx/.crt/.key` 等证书文件。
- 证书口令可通过静态逆向获得（Java 常量或 native 函数返回），客户端私钥为软件存储、可导出。
- 代理工具支持客户端证书（Fiddler/Burp/HttpCanary），设备代理与证书已配置好。

# 利用步骤

1. 确认 mTLS：Burp/Fiddler 中该请求返回 400 且响应体为 `No required SSL certificate was sent`（nginx 特征）；开启 pinning 绕过模块仍无效。
2. 解包 APK，在 `assets/`、`res/raw/` 搜索 `.p12/.pfx`（本文 assets 下为 `client.crt/client.csr/client.key/client.p12`）。
3. 反编译（GDA/JEB/jadx）搜 `PKCS12`/`KeyStore` 定位加载点：`KeyStore.getInstance("PKCS12")` 后紧跟 `load(getAssets().open("client.p12"), password)`，记录 password 的来源表达式。
4. 跟进口令来源：若 Java 封装方法只调用 native 方法（如 `Null_getStorePassword(p0)`），在 `<clinit>` 中确认 `System.loadLibrary("soul-netsdk")` 得到 .so 名。
5. IDA 打开对应 .so，在 Exports/字符串中搜 `getStorePassword`，定位 `Java_<包名>_<类>_getStorePassword`，F5 查看伪代码：按 AppId/渠道字符串分支返回不同口令，读出目标分支的字符串即为 p12 口令。
6. 用口令转换/导入证书：
   - Fiddler：`openssl pkcs12 -in client.p12 -out ClientCertificate.pem -nodes`（输入口令）→ `openssl x509 -outform der -in ClientCertificate.pem -out ClientCertificate.cer`，放到 Fiddler 提示的 `<Fiddler 安装目录>\Fiddler2\ClientCertificate.cer`。
   - Burp：User options → SSL → Client SSL Certificate → Add，Destination host 填目标域（可用通配符如 `*.example.com`），类型选 File (PKCS#12)，选择 `client.p12` 并输入口令。
7. 重新抓包：400 消失，服务端返回 200，请求/响应明文可见（本文 `/account/user/validate` 由 400 变为 200 JSON）。

# PoC

```bash
# p12 口令来自 IDA 中 getStorePassword 的返回分支
# p12 -> PEM -> DER（Fiddler 需要 .cer）
openssl pkcs12 -in client.p12 -out ClientCertificate.pem -nodes   # 提示 Enter Import Password 时输入逆向口令
openssl x509 -outform der -in ClientCertificate.pem -out ClientCertificate.cer
# 将 ClientCertificate.cer 放入 <Fiddler 安装目录>\Fiddler2\
```

```text
Burp: User options -> SSL -> Client SSL Certificate -> Add
  Destination host: *.example.com
  Certificate type: File (PKCS#12)
  Certificate file: client.p12
  Password: <逆向得到的口令>
```

# 变体与关联

- 变体（运行时导出）：r0capture 在 SSL/KeyManager 层直接导出 p12（默认口令 r0ysue），见 [[mobile-android-mtls-r0capture-client-cert-export]]。
- 变体（keystore 由 native 生成/文件为诱饵）：Frida Hook `KeyStore.load(InputStream, char[])` 同时截获口令与真实密钥库字节，见 [[mobile-android-mtls-bks-keystore-load-hex-dump-keystore-explorer]]。
- 变体（私钥不落 KeyStore）：Hook `libconscrypt_jni.so` 的 `EVP_parse_private_key` dump 私钥 DER，见 [[mobile-android-conscrypt-native-client-key-extract]]。
- 变体：HttpCanary 等移动端抓包工具同样支持添加客户端证书；p12 转 PEM+KEY 可导入 mitmproxy。
- 关联：[[mobile-android-ssl-pinning-bypass-cert-frida]]（单向 pinning 绕过，与 mTLS 是两类问题）。
- 边界：私钥在 TEE/StrongBox 不可导出、口令动态且不可 Hook、服务端叠加证书与设备绑定/attestation 时，仅导入证书仍可能被拒。

# 检测与防御

- 客户端：不要把客户端证书与口令一并打包进 APK；口令即使放入 native 也只是提高逆向门槛，应使用 AndroidKeyStore/TEE 生成并持有私钥（不可导出），配合 attestation 绑定设备。
- 服务端：对客户端证书做指纹白名单/吊销检查，叠加应用层签名、时效与设备指纹，降低证书被提取复用后的价值。
- 检测：同一客户端证书被多个来源/设备使用；TLS 指纹与设备不一致；APK 内出现 p12/pfx 及明文口令线索；设备存在 root/Frida/Hook 框架。
