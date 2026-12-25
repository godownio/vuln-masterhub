---
id: mobile-android-okhttp-requestcrypto-aes-cbc-hook-native-static-key-ida
title: Android 请求体 AES/CBC/PKCS5 加密逆向：Hook RequestCrypto 自吐明文与 key，IDA 还原 native 静态注册函数取 release key
type: scenario
domain: mobile
path: mobile/android
technique: android-requestcrypto-aes-cbc-hook-native-jni-static-key-recovery
tags:
- android
- frida
- hook
- aes
- cbc
- traffic-decryption
- jni
- ida
- okhttp
- reverse-engineering
severity: medium
confidence: high
cve: []
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1080
  verified_at: '2026-12-12T15:28:07+08:00'
  notes: 已对照原文19张图核对；encrypt/genAES与IDA静态注册l_m分支key截图一致，release key 0199bec97dfa5e0d，IV=key；非组件漏洞未填版本
url: /docs/mobile/android/mobile-android-okhttp-requestcrypto-aes-cbc-hook-native-static-key-ida/
draft: false
kb_aliases:
- RequestCrypto genAES Hook
- AES/CBC/PKCS5Padding 流量解密
- native 静态注册 key 还原
- AES key 在 so 数据段
- Android 请求体 Base64 AES 逆向
---

## 一句话结论

App 的 OkHttp 拦截器把请求体加密为 `Base64(AES/CBC/PKCS5Padding(明文, key, key))`，key 由 JNI 方法按 `isRelease` 分支返回固定 16 字节；Frida Hook `RequestCrypto.encrypt`/`genAES` 可直接拿到明文、key 与密文，再用 jadx 确认算法常量、IDA 分析静态注册的 `Java_com_hellobike_library_encrypt_l_m` 还原 release 分支 key（数据段 16 字节 ASCII `0199bec97dfa5e0d`），即可离线解密或重新构造加密流量。

## 原理

- **现象**：抓包看到 POST/响应 body 是一段 Base64，头部还有 `Signature`、`Nonce`、`Timestamp` 等字段；尝试直接 hook `Cipher.doFinal` 只会得到输入输出，仍需要 key。
- **Java 层加密实现**：jadx 中 `com.hellobike.library.encrypt.RequestCrypto.encrypt(String src)` 的逻辑为
  `Base64.encodeToString(genAES(src, new String(native m(bytes, this.isRelease ? 0 : 1), UTF_8), 0), 0)`；
  `genAES(data, key)` 则是 `SecretKeySpec(key.getBytes(), "AES")` + `Cipher.getInstance("AES/CBC/PKCS5Padding")` + `init(ENCRYPT_MODE, keySpec, new IvParameterSpec(key.getBytes()))` + `doFinal(data)`——**IV 等于 key 本身**，模式常量来自 `C8479a.f30298b = "AES/CBC/PKCS5Padding"`。
- **key 在 native 生成**：`genAES` 的 key 来自 `m87066a(bytes, i)` → 静态注册的 native 方法 `m87064m(byte[], int)`（`System.loadLibrary("native-lib")`）。IDA 中对应导出符号 `Java_com_hellobike_library_encrypt_l_m`：`NewByteArray(16)` 后按参数 `i` 取 16 字节——`i != 0` 时指向 `.rodata` 的 `"1234567890123456657aec76a8c97f98f08f"`（只拷贝前 16 字节 `1234567890123456`），`i == 0` 时指向 `xmmword_A8AF0`，其 16 字节为 ASCII `0199bec97dfa5e0d`（即 release 包实际使用的 key）。
- **为什么成立**：对称加密的 key 必须能到达客户端，本例既硬编码在 so 数据段、又可通过 Java 分支选择；Frida 在 Java 层 Hook `encrypt/genAES` 能同时拿到入参明文与 key，不必每次逆向；即使不做动态 Hook，按 `AES/CBC/PKCS5Padding`、IV=key 与静态 key 也可离线复刻加解密。
- **与签名头的关系**：`Signature`/`Nonce`/`Timestamp` 等是独立的业务签名/防重放字段，本卡只解决 body 加解密；重放时仍需按原逻辑处理这些头。

## 触发条件

- 目标 App 使用 OkHttp 拦截器在 Java/Kotlin 层对 body 做 AES 加密，算法与模式可在反编译代码中定位。
- 加密类/方法可被 Frida Hook（未做方法内联/加固到不可 hook），或能静态还原 native key 生成逻辑。
- 已具备 Frida 可用环境（若 App 有 Frida 检测需先绕过，见关联卡）。
- 仅限授权逆向与抓包测试；SSL Pinning 需已绕过或未启用。

## 利用步骤

1. 抓包确认 body 为 Base64 密文，记录请求头中的签名/时间戳字段。
2. 在 jadx 搜索 `encrypt`、`AES`、`CBC`，定位 `RequestCrypto.encrypt` 与 `genAES`，确认 `Base64(AES/CBC/PKCS5Padding)` 与 `IvParameterSpec(key)`。
3. Frida Hook `RequestCrypto.encrypt`：打印入参（明文）与返回值（密文），确认 hook 位置正确。
4. 再 Hook `genAES(data, key)`：打印 `data` 与 `key`，本例 release 包 key 为 `0199bec97dfa5e0d`。
5. 静态还原：在 IDA 打开 `native-lib`，按导出符号 `Java_com_hellobike_library_encrypt_l_m`（静态注册命名）分析分支；读出 `xmmword_A8AF0` 的 16 字节并转 ASCII，得到 release key；`i != 0` 分支取字符串前 16 字节作为 debug key。
6. 用 key + IV=key 在 Python/CyberChef 解密请求与响应，或加密构造请求重放；如需改包，保持签名/时间戳头与原逻辑一致。

## PoC

```javascript
// Hook 加密入口：拿到明文、密文
function hook_encrypt() {
    Java.perform(function () {
        var RequestCrypto = Java.use("com.hellobike.library.encrypt.RequestCrypto");
        RequestCrypto.encrypt.implementation = function (a) {
            console.log("plain ==============> ", a);
            var result = this.encrypt(a);
            console.log("cipher =============> ", result);
            return result;
        };
    });
}

// Hook key 生成：拿到 genAES 的 data 与 key
function hook_genAES() {
    Java.perform(function () {
        var RequestCrypto = Java.use("com.hellobike.library.encrypt.RequestCrypto");
        RequestCrypto.genAES.implementation = function (data, key) {
            console.log("data ===============> ", data);
            console.log("key ================> ", key);
            var result = this.genAES(data, key);
            console.log("result =============> ", result);
            return result;
        };
    });
}
```

```python
import base64
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

key = b"0199bec97dfa5e0d"          # release 分支；IV 与 key 相同
ct = base64.b64decode(body_b64)
pt = unpad(AES.new(key, AES.MODE_CBC, key).decrypt(ct), 16)
print(pt)
```

说明：类名、分支 key 与 Hook 脚本取自本例调试输出；未在本机复跑。

## 变体与关联

- [[mobile-android-frida-detection-florida-dlopen-delete-detector-so]]：本例 Hook 前必须先绕过 App 的 Frida 检测（Florida/删检测库），是本卡的使能步骤。
- [[mobile-android-aes-random-key-hook-fixed-iv-decrypt]]：同样是抓包 + Hook 解 AES/CBC，但 key 为随机并随包传输、IV 固定；本卡 key 静态在 native 层、IV=key。
- [[mobile-android-frida-hook-native-key-material-precomputed-mapping]]：Hook native 函数取密钥材料；本卡则用 IDA 静态还原静态注册函数，二者可互证。
- [[tools-frida-active-call-static-native-jni-key-iv-des]]：主动调用 JNI 静态方法直接取 key/iv 的另一路线，适用于 key 为方法返回值而非数据段常量的情况。
- 变体：`isRelease` 分支可用 Hook 字段/参数强制走 debug key；若 key 参与签名，重放时需同步签名头；不同版本 key 与类名可能变化，需按版本重新定位。
- 边界：Java 层加密被内联/加固或改为白盒时 Hook 失效；服务端若做密钥协商/一次一密则静态 key 不成立。

## 检测与防御

- 防御（App 侧）：不要把对称密钥硬编码在 so/数据段或仅靠 isRelease 分支区分；使用服务端协商的一次一密或白盒方案；对关键加密类做代码混淆/内联，并增加 Frida/动态注入检测。
- 检测（安全侧）：对 API 流量做异常重放与签名校验；监控同一 Nonce/Timestamp 的重复使用；对客户端完整性（SO 哈希、进程注入）做服务端风控。
- 测试侧：仅授权环境抓包与逆向，不在生产环境重放敏感请求。
