---
id: mobile-android-hardcoded-des-key-static-decrypt-traffic
title: 硬编码 DES 密钥 + 静态复刻 encrypt 方法：离线解密 APP 数据包（无 sign 可爆破）
type: scenario
domain: mobile
path: mobile/android
technique: android-hardcoded-des-key-static-decrypt-traffic
tags:
- android
- reverse
- des
- hardcoded-key
- traffic-decrypt
- crypto
- mobile
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1050
  verified_at: '2026-12-10T18:51:31+08:00'
  notes: 已对照原文全文与图07-08核对：DES常量PASSWORD_CRYPT_KEY硬编码、encrypt实现SecureRandom加DESKeySpec、静态复刻解密请求与返回包均与原文一致；无sign可爆破为原文风险评估未演示；dedup仅related非同链；未复跑
url: /docs/mobile/android/mobile-android-hardcoded-des-key-static-decrypt-traffic/
draft: false
kb_aliases:
- PASSWORD_CRYPT_KEY
- DES 硬编码密钥
- 复制加密方法到 IDEA 解密
- 数据包解密
- 无 sign 校验爆破
- APK 加解密逆向
---

## 一句话结论

应用把 DES 对称加密的密钥以字符串常量（`PASSWORD_CRYPT_KEY`）硬编码在 Java 代码中，脱壳反编译后算法与密钥一览无余；把 encrypt/decrypt 方法复制到本地 IDE 或按同样参数重写，即可离线解密抓包得到的密文。原文进一步指出解密后的请求没有 sign 校验，可据此对用户名/密码等参数做爆破（原文未实际爆破，属风险评估）。

## 原理

- 客户端做应用层加密时必须把密钥下发到客户端；硬编码密钥等于对任何拿到 APK 的人公开密钥，加密只提高抓包阅读成本，不构成保密边界。
- 本例加密类中定义 `public static final String DES = "DES"` 与 `public static final String PASSWORD_CRYPT_KEY = "<硬编码常量>"`；`encrypt(byte[] data, byte[] key)` 的实现为：`SecretKeyFactory.getInstance("DES").generateSecret(new DESKeySpec(key))` → `Cipher.getInstance("DES")` → `cipher.init(ENCRYPT_MODE, secretKey, new SecureRandom())` → `cipher.doFinal(data)`。解密只需以解密模式 init 同一密钥。
- 反编译拿到该类后，把方法原样复制到本地 IDE（补齐依赖）或按算法等价重写，喂入抓包密文即可得到明文 JSON，原文以此成功解密请求与返回包。
- 无 sign/签名参数意味着服务端不区分原始客户端构造的请求与攻击者离线构造的请求：可重加密任意参数发包，对登录/查询接口做遍历、重放与口令爆破（原文结论，未实际演示爆破）。
- 为什么整条链成立：加解密完全在客户端且密钥静态，通信机密性只依赖 TLS；一旦流量可被测试者获取（代理、设备侧抓包），密文即可离线还原，签名缺失又移除了服务端拒绝伪造请求的最后一道校验。

## 触发条件

- APK 可脱壳/反编译（本文为 360 免费加固，可用 frida-dexdump、blackdex 等脱壳），加密算法与密钥位于 Java 层。
- 流量中存在可复制的应用层密文字段，且无一次性 nonce/会话密钥绑定。
- 服务端无 sign/HMAC 校验、无频率限制与验证码时，爆破/遍历风险成立。

## 利用步骤

1. 脱壳得到真实 dex，用 jadx 搜索 `encrypt`、`Cipher`、`SecretKeySpec`、`DESKeySpec` 及密钥常量，定位加密类。
2. 确认算法（本例 DES）、密钥常量来源、工作模式与填充。
3. 抓包获取登录/查询请求中的密文字段（响应包同样可解）。
4. 把 encrypt/decrypt 方法复制到本地 IDE 并补依赖，或按参数等价重写（Python/OpenSSL 亦可）；对密文解密验证明文结构。
5. 检查请求是否带 sign/签名/时间戳校验；若无，在授权范围内评估对用户名、密码、业务参数做爆破/遍历的可行性。

## PoC

```java
// 原文思路：复用 APK 内的 DES 加密逻辑，以解密模式调用
SecretKeyFactory kf = SecretKeyFactory.getInstance("DES");
SecretKey key = kf.generateSecret(new DESKeySpec(PASSWORD_CRYPT_KEY.getBytes()));
Cipher cipher = Cipher.getInstance("DES");
cipher.init(Cipher.DECRYPT_MODE, key, new SecureRandom());
byte[] plain = cipher.doFinal(capturedCipherBytes); // 抓包得到的密文字节
```

说明：原文将加密类复制进 IDEA 后解密抓包数据包，成功得到明文；密钥常量与包结构原文已打码，本库未复跑。

## 变体与关联

- 变体：算法换 AES/3DES/SM4/RC4；密钥硬编码在 native 层固定常量、或字符串经异或/编码后运行时还原；密钥由服务端下发但随包传输。
- 关联：[[mobile-android-param-encryption-des-md5-timewindow]]（DES 但密钥由 MD5(业务串+盐+时间窗) 派生，需复现派生逻辑）、[[mobile-android-frida-locate-cipher-by-packet-string-log-plaintext]]（以抓包特征串定位加密调用链并 Frida hook 打印明文）、[[mobile-android-native-fixed-key-sorted-params-md5-sign-replay]]（固定密钥+签名重放）。
- 边界：密钥会话级动态下发并绑定认证、请求带 sign/HMAC+时间戳/nonce 防重放、算法下沉 native 且强混淆时，静态复刻成本显著上升；客户端加密始终不构成服务端授权与防伪边界。

## 检测与防御

- 检测：静态搜索 `Cipher.getInstance`、`DESKeySpec`、`SecretKeySpec` 与硬编码字符串常量；抓包识别密文字段并尝试用泄露密钥解密验证。
- 防御：客户端加密只应作为纵深防御，通信机密性依赖 TLS 与证书校验；服务端必须校验 sign/HMAC、时间戳与 nonce，登录与查询接口限速、加验证码；避免硬编码长期密钥，使用会话级密钥并随认证下发。
