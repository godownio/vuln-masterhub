---
id: mobile-android-apk-aes-cbc-random-iv-prepend-request-protocol-replay
title: Android APK 请求协议逆向：硬编码 AES/CBC/PKCS5 密钥 + 随机 16 字节 IV 前置密文再 Base64（表单 d 参数），还原 buildPayload 后重写客户端发加密 JSON 直连后端接口
type: scenario
domain: mobile
path: mobile/android
technique: apk-hardcoded-aes-cbc-random-iv-prepend-protocol-replay
tags:
- mobile
- android
- apk
- jadx
- aes-cbc
- hardcoded-key
- random-iv
- protocol-reverse
- replay
- api
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1333
  verified_at: '2026-12-16T21:47:41+08:00'
  notes: 已对照原文与 4 张截图核对：buildPayload 的 16 字节硬编码 SecretKeySpec、AES/CBC/PKCS5Padding、new SecureRandom().nextBytes(iv)、byte[ct.length+16] 前置 IV、Base64(…,0)、mParams.put(d,…) 与原文代码逐句一致；LoginActivity(PayloadRequest(JSON username/password/cmd=getTemp))、ThermostatModel.setTargetTemperature(cmd=setTemp+temp) 与原文一致；重写 Java 客户端 sendCommand 直连后端发加密 JSON 与原文一致。无来源 URL/作者/文章 ID/赛事名（App 包名、后端 IP 与短链均未入卡，PoC 用 http://backend/ 占位），domain 与 path 首段一致（mobile/android），affected_versions 未设正确（原文无版本声明），dedup 自命中 1 条，related 为 OkHttp RequestCrypto/固定 IV/DES 时间窗等不同 App 与协议实例，判 new 成立。
url: /docs/mobile/android/mobile-android-apk-aes-cbc-random-iv-prepend-request-protocol-replay/
draft: false
kb_aliases:
- AES/CBC/PKCS5Padding 硬编码密钥 + 随机 IV 前置
- IV||密文 Base64 请求体还原
- buildPayload parseNetworkResponse 还原
- APK 加密协议重放客户端
- d 参数 AES 加密 JSON
- APK 反编译还原加密接口
---

## 一句话结论

App 的请求类是 Volley `Request` 子类：`buildPayload(json)` 用 dex 里硬编码的 16 字节 `SecretKeySpec(..., "AES")`、`Cipher.getInstance("AES/CBC/PKCS5Padding")` 和 `new SecureRandom().nextBytes(iv)` 加密 JSON，再把 `iv` 放在密文前面（`byte[ct.length+16]`，前 16 字节 IV + 密文）并 Base64，作为表单参数 `d` POST 到后端；响应 `parseNetworkResponse` 用同一密钥解密。用 jadx 反编译还原 `buildPayload`/`parseNetworkResponse` 后，自己重写一个 Java（或 Python）客户端构造 `{username, password, cmd, temp}` JSON 加密发送，即可绕过 App 界面直连后端接口——本文借此对 `username` 字段做 SQL 注入。

## 原理

- **客户端对称加密不等于认证**：密钥 `SecretKeySpec` 与算法常量硬编码在 APK（dex）里，随 APK 一起公开；攻击者反编译即可获得完整加密/解密算法与密钥，伪造任意加密请求。
- **IV 前置格式**：`new SecureRandom().nextBytes(bArr)` 生成 16 字节随机 IV；`Cipher.init(ENCRYPT_MODE, key, new IvParameterSpec(iv))` 加密 `jSONObject.toString().getBytes()`；`bArr2` 前 16 字节拷贝 IV、后面拷贝 `doFinal`；再 `Base64.encodeToString(bArr2, 0)`。解密方从 Base64 解码后的前 16 字节取 IV、其余为密文，因此每次请求密文不同但服务端可解——并无会话绑定/签名/时间戳。
- **接口与业务字段还原**：`LoginActivity.attemptLogin()` 组 `{"username","password","cmd":"getTemp"}` 走 `PayloadRequest`；`ThermostatModel.setTargetTemperature()` 用 `cmd:"setTemp"` + `temp` 字段；`ThermostatActivity` 等也复用同一请求类。反编译后可直接看到后端地址（`http://<backend>/`，`d` 参数）。
- **可重放/可改动**：因为没有额外完整性保护（无 HMAC/签名），改 JSON 任意字段后重新按算法加密，就是一份合法请求；后端若未对参数做参数化，注入就在这里。
- **为什么能绕过 App 限制**：前端界面只是调用同一 HTTP 接口；自写客户端可发送任意 `cmd`、任意 `username`（包括注入 payload），不受 APK 校验逻辑约束。

## 触发条件

- 目标 Android App 与后端 API 之间用对称加密（如 AES/CBC/PKCS5Padding）封装 JSON 请求体，密钥硬编码在 APK 内；
- 请求体加密格式可还原（IV 随机前置/固定、Base64、字段名与目标 URL 在反编译代码中可见）；
- 后端接口可从攻击者位置直接访问（不依赖 App 内绑定/设备指纹等额外校验）；
- 后端对解密后的字段未做参数化（本文为后续 SQL 注入的前置条件）。

## 利用步骤

1. 取 APK，用 jadx（或 apktool + 反编译）打开，读 `AndroidManifest.xml` 找到 Activity（如 `LoginActivity`、`ThermostatActivity`）。
2. 找网络请求类（继承 Volley `Request` 的 `PayloadRequest`）：读 `buildPayload` 确认 16 字节密钥 `SecretKeySpec`、`Cipher.getInstance("AES/CBC/PKCS5Padding")`、随机 IV 生成、`iv` 前置拼接、Base64 与表单参数名 `d`、URL；读 `parseNetworkResponse` 确认解密/解码响应的方式。
3. 从调用点梳理 JSON 字段与 `cmd` 取值（如 `getTemp`、`setTemp` + `temp`）。
4. 按同样算法重写加密函数与 `sendCommand(username, password, cmd[, tmp])`（Java 或 Python + Crypto），POST `d=<Base64(iv||AES-CBC(json))>`。
5. 先发合法命令验证解密/回包正确（如 `{"temperature":73,"success":true}`），再改 `username` 等字段进行注入/枚举（本文 `'||sleep(10)#` 见 SQL 注入卡）。

## PoC

```java
// 还原自 APK 反编译的 buildPayload（密钥为 dex 中硬编码 16 字节数组）
byte[] key = new byte[]{(byte)56,(byte)79,(byte)46,(byte)106,(byte)26,(byte)5,(byte)-27,(byte)34,
                        (byte)59,Byte.MIN_VALUE,(byte)-23,(byte)96,(byte)-96,(byte)-90,(byte)80,(byte)116};
SecretKeySpec secretKeySpec = new SecretKeySpec(key, "AES");
byte[] iv = new byte[16];
new SecureRandom().nextBytes(iv);
Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
c.init(Cipher.ENCRYPT_MODE, secretKeySpec, new IvParameterSpec(iv));
byte[] ct = c.doFinal(jsonObject.toString().getBytes());
byte[] out = new byte[ct.length + 16];
System.arraycopy(iv, 0, out, 0, 16);
System.arraycopy(ct, 0, out, 16, ct.length);
String d = Base64.encodeToString(out, 0);
// POST 到后端：Content-Type: application/x-www-form-urlencoded  body: d=<Base64>
```

```java
// 自写客户端：构造任意 JSON 并加密发送
public static String sendCommand(String username, String password, String cmd, String temp) throws Exception {
    JSONObject j = new JSONObject();
    j.put("username", username);
    j.put("password", password);
    j.put("cmd", cmd);
    if (temp != null) j.put("temp", temp);
    String payload = buildPayload(j);     // 同上：Base64(IV || AES/CBC/PKCS5(json))
    // POST d=payload 到后端的固定地址，响应 parseNetworkResponse 解密即得 JSON
    return parseNetworkResponse(post("http://backend/", "d=" + URLEncoder.encode(payload, "UTF-8")));
}
```

```text
请求体结构:
  d = Base64( 16-byte random IV || AES-128-CBC-PKCS5( JSON, key=硬编码16字节 ) )
响应:
  Base64( IV || AES-CBC(JSON) )  -> {"temperature":73,"success":true}
```

## 变体与关联

- **同类移动端协议逆向卡**：[[mobile-android-aes-cbc-sign-header-hash-rotate]]（AES-CBC 固定 key/IV 加密签名 header）、[[mobile-android-okhttp-requestcrypto-aes-cbc-hook-native-static-key-ida]]（OkHttp 拦截器 `Base64(AES/CBC/PKCS5(明文,key,key))` + Frida hook）、[[mobile-android-encrypted-body-sign-nonce-timestamp-replay-bypass]]（AES/CBC + 签名/Nonce/Timestamp 防重放 + AutoDecoder）、[[mobile-android-param-encryption-des-md5-timewindow]]、[[mobile-android-apk-aes-hardcoded-config-mail-decrypt]]（APK 硬编码 key 解密配置）等。
- **变体**：IV 固定（=key 或固定数组）、key 由 JNI 返回、请求带签名/nonce/timestamp（需要还原签名而不是只加密）、返回包也加密；加密算法可为 DES/3DES/RC4/SM4 等。
- **后续链**：把加密层剥开后，后端参数（用户名等）直接暴露给 SQL 注入/越权；例如 [[web-generic-sqli-if-ascii-substr-sleep-time-blind-java-binary-search]] 的 `'||sleep(10)#` 时间盲注。
- **边界**：若 App 有证书绑定（pinning）不妨碍自写客户端直连 HTTP API；若服务端加签名、设备指纹、TLS 客户端证书或风控则需继续逆向；密钥若走远程下发/白盒加密需要动态分析（Frida hook）。

## 检测与防御

- **服务端**：不要把“客户端加密”当认证——密钥随 APK 公开；对接口加真正的认证（登录态 token）、请求签名（HMAC + server-side secret + nonce + timestamp）、参数化查询防止后续注入；服务端校验字段范围/枚举。
- **客户端**：不要硬编码对称密钥（可改用动态白盒/远端签名服务、密钥分片、加固）；接受“请求可被完整还原重放”的事实。
- **检测**：反编译可见 `SecretKeySpec`/`IvParameterSpec`/`AES/CBC/PKCS5Padding` 常量与随机 IV 前置拼接；服务端日志中同源大量异常 `d` 参数（超长 Base64）、内容变化但无签名；接口流量中 `d` 解密后出现注入语法。
