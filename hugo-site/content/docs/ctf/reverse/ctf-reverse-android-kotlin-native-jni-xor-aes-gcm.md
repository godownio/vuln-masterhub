---
id: ctf-reverse-android-kotlin-native-jni-xor-aes-gcm
title: Kotlin/Native so 保留符号的 Android 逆向：JNI 自注册定位 native_natget，XOR 常量还原 AES-GCM key 与 AAD 解密
type: scenario
domain: ctf
path: ctf/reverse
technique: kotlin-native-jni-symbol-xor-aes-gcm-aad-decrypt
tags:
- ctf
- reverse
- android
- kotlin-native
- jni
- aes-gcm
- xor
- native
- jeb
- ida
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1072
  verified_at: '2026-12-11T18:04:16+08:00'
  notes: 已对照全文与15张图片核对：build.gradle isMinifyEnabled=false+keepDebugSymbols **/*.so(图01)、JEB中generateIV=[49,49,52,53,49,52]、AES/GCM/NoPadding与密文(图02)、GCMParameterSpec 0x80(图03)、两数组分别^23和^8得atrikeys/syekirta(图04)、updateAAD(getAt)与iv+ciphertext再Base64(图05/06)、IDA中native_natget三参数/9字节key 01 1f 09 11 15 1f 0e 0a 17/双异或循环(图07-11)、mysecret+add(图13/14)、CyberChef AES-GCM解出 flag(图15)均一致；未复跑PoC
url: /docs/ctf/reverse/ctf-reverse-android-kotlin-native-jni-xor-aes-gcm/
draft: false
kb_aliases:
- Kotlin/Native 逆向
- keepDebugSymbols 保留 so 符号
- native_natget
- JNI_OnLoad RegisterNatives
- AES-GCM AAD 还原
- Kotlin ByteArray XOR 还原 key
---

## 一句话结论

APK 用 Kotlin 编写并以 Kotlin/Native 实现 JNI 时，若 `build.gradle` 打开 `jniLibs.keepDebugSymbols += "**/*.so"`（且未 minify），so 中的 `@CName` 函数符号会保留：在 JEB 中从 `AES/GCM/NoPadding`、`GCMParameterSpec(0x80, iv)` 与 `check` 里的 Base64 密文定位协议，在 Button 回调里把两个硬编码 byte 数组分别 XOR 常量拼出 16 字节 AES key，再在 IDA 中按符号搜到 `native_natget` 静态还原 AAD（9 字节本地 key 的 `i%9` 与固定字节双异或后拼接 "add"），最后用 key/IV/AAD 对 GCM 密文解密即可。

## 原理

- **Kotlin/Native 的 JNI 形态**：Kotlin 顶层函数加 `@CName("native_natget")` 编译为带该名字的本地函数，`JNI_OnLoad` 里通过 `RegisterNatives` 把 `native_natget` 与签名 `([B)Ljava/lang/String;` 绑定到 JNI 类；与普通 C/JNI 不同，源码里没有 `Java_...` 形式的导出名，动态注册表才是入口。
- **符号保留是突破口**：Release 构建里 `isMinifyEnabled = false` 且 `jniLibs { keepDebugSymbols += "**/*.so" }`，Kotlin/Native 生成的 so 未 strip，IDA/objdump 可直接按名字搜到 `native_natget`，无需动态调试或 Unicorn 模拟。
- **Java 层密钥构造**：Button 回调把两个硬编码数组分别逐字节 XOR 常量（0x17 与 0x08）后拼接成 16 字节 key；这类“常量数组 + 单字节异或”是可逆混淆，逆向时按循环逐字节还原即可（本例得到 `atrikeys`+`syekirta`）。
- **AES-GCM 参数**：`Cipher.getInstance("AES/GCM/NoPadding")`，`GCMParameterSpec(0x80, iv)` 表示 128 位 tag；`generateIV()` 返回 `49,49,52,53,49,52`（ASCII `114514`），加密结果把 IV 放在密文前面再整体 Base64（`ArraysKt.plus(iv, ciphertext)`），因此 Base64 解码后前 6 字节是 IV、其余是密文+tag。
- **AAD 由 native 生成**：`native_natget(byte[]{0x7B,0x71,109,99,97,0x7A,0x7C,105})` 在 so 内对每个字节做 `in[i] ^ xorKey[i % 9] ^ xorKey[8]`（xorKey 为本地 9 字节常量 `01 1f 09 11 15 1f 0e 0a 17`），结果 `mysecret` 再 `String#plus("add")` 返回 `mysecretadd`，Java 层 `cipher.updateAAD(...)` 把它作为 AAD——AAD 不参与密文传输，必须从 native 逻辑还原或 Frida 动调取得。
- **为什么能解**：GCM 解密需要 key、IV、tag 与 AAD 四者齐全；key/IV 在 Java 层可静态还原，AAD 在保留符号的 so 中可静态还原，密文自带 tag（Java doFinal 输出 ciphertext||tag），四项齐备即可离线解密。

## 触发条件

- 目标是 Kotlin/Kotlin-Native 的 Android 应用，JNI 函数通过 `RegisterNatives` 动态注册（`JNI_OnLoad` + `@CName`）。
- so 未 strip（`keepDebugSymbols` 或 debug 构建），可静态按符号定位函数；若已 strip，则需要 Frida hook 或 Unicorn 模拟。
- 加密使用标准 `Cipher`（AES/GCM/NoPadding），key/AAD 由可逆的常量异或/拼接生成，而非服务端下发或白盒加密。
- 密文样本可获得（如校验函数中的 Base64 常量）。

## 利用步骤

1. JEB 反编译 APK（jadx 对 ProGuard/Kotlin 混淆结果可能异常，原文用 JEB）：在 `SearchActivityKt.check` 找到目标 Base64 串与 `AES/GCM/NoPadding` 的 `createCipher()`。
2. 读 `generateIV()` 得到 IV（ASCII `114514`），读 `getGCMParameterSpec(0x80, iv)` 确认 tag 128 位；确认加密后 `ArraysKt.plus(iv, doFinal(...))` 再 Base64，即 Base64 前缀为 IV。
3. 在 Button onClick 中找到两个硬编码 byte 数组及各自的异或常量，逐字节还原并拼接得到 16 字节 AES key。
4. 找 JNI 类：静态块 `System.loadLibrary("ezcompose")` + `JNI.INSTANCE.native_natget(new byte[]{...})`；查看 `build.gradle` 确认 `keepDebugSymbols`。
5. IDA 打开 so，按符号搜 `native_natget`：读入参数组、本地 9 字节 xorKey（data 段 `01 1f 09 11 15 1f 0e 0a 17`）与循环 `out[i] = in[i] ^ xorKey[i%9] ^ xorKey[8]`，以及末尾 `String#plus("add")`，还原 AAD。
6. 用 AES-GCM 解密：key 为 16 字节 key，IV 为 Base64 前 6 字节，AAD 为还原值，密文为其余字节（含 16 字节 tag），CyberChef AES Decrypt（Mode GCM，Input Hex，GCM Tag 单独填）或脚本解密得到 flag。

## PoC

```python
from base64 import b64decode
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

blob = b64decode("MTE0NTE0HMuJKLOW1BqCAi2MxpHYjGjpPq82XXQ/jgx5WYrZ2MV53a9xjQVbRaVdRiXFrSn6EcQPzA==")
iv, ct = blob[:6], blob[6:]                      # 前 6 字节为 IV，其余为 ciphertext||tag

a = [0x76, 99, 101, 0x7E, 0x7C, 0x72, 110, 100]  # Button 回调中的两个常量数组
b = [0x7B, 0x71, 109, 99, 97, 0x7A, 0x7C, 105]
key = bytes(x ^ 0x17 for x in a) + bytes(x ^ 0x08 for x in b)   # atrikeys + syekirta

aad = b"mysecretadd"                              # native_natget 还原值
print(AESGCM(key).decrypt(iv, ct, aad))
```

## 变体与关联

- 若 so 已 strip 或符号丢失，可改用 Frida hook `native_natget` 直接取返回值（原文指出返回值固定，动调同样可行）；或用 IDA 从 `RegisterNatives` 的 `JNINativeMethod` 表定位真实函数地址。
- 同类 Android 逆向组合已有独立卡：JNI `RegisterNatives` 识别真实函数（符号指向假实现）、native 字符串表 XOR 还原 AES key、手势/SHA-256/JNI/AES-CBC 多段链；本卡新增的是“Kotlin/Native + keepDebugSymbols + GCM/AAD”这一组合。
- 若 AAD 每次随机，则需要完整还原 native 伪随机或 hook 取值；本例固定 AAD 使静态还原即可闭环。
- 密文前缀即 IV 的封装方式在自研 App 中常见，解密前先确认 IV 是否随密文一起传输，避免把 IV 当作密文开头。

## 检测与防御

- 开发侧：发布构建应 strip so（不设置 `keepDebugSymbols`）、开启 minify/混淆；不要把 key、AAD、IV 的生成逻辑以可逆异或硬编码在客户端。
- 加密协议应使用服务端下发/协商密钥或白盒密码学，AAD 也不应作为可静态复现的常量。
- 逆向检测（针对恶意样本分析场景）：关注 `System.loadLibrary` + `RegisterNatives` 组合、Kotlin/Native 特征符号（`kfun:`、`Kotlin_ByteArray_get/set`）与 `Cipher.getInstance("AES/GCM/NoPadding")` 的同现。
