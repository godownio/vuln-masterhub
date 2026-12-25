---
id: mobile-android-sign-so-native-md5-calculate-generator-sig-dynamic-break
title: App 请求 sig 在 native SO 内做 MD5：JEB 追 generatorSig→System.loadLibrary("release_sig")→IDA 搜 JNI 导出 nativeGeneratorSig→GeneratorSIG→MD5_Calculate，动态断点取 R0 明文与返回值密文验证
type: scenario
domain: mobile
path: mobile/android
technique: android-sign-so-generator-sig-md5-calculate-dynamic-break
tags:
- mobile
- android
- reverse
- so
- jni
- signature
- md5
- jeb
- ida
- dynamic-debug
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1305
  verified_at: '2026-12-15T18:59:06+08:00'
  notes: 已对照原文与17张图核对：Fiddler sig 32hex（img/01）、JEB SigEntity 的 loadLibrary(release_sig)/generatorSig/nativeGeneratorSig 声明（02-04）、apk 内 librelease_sig.so（05）、IDA Exports Java_com_meitu_secret_SigEntity_nativeGeneratorSig 与 GeneratorSIG 拼 SECRET_KEY/Tw5AY783H@EU3#XC 后调 MD5_Calculate（06-08）、MD5_Calculate 的 MD5_Init/Update/Final+sprintf 循环（09/10 图）、动态断点 R0 明文 update/h5_zip...Tw5AY783H@EU3#XC 与密文 7d12ef85fa0c66c7a549d8cd9336f22c（11-16）、在线 md5 对拍一致（17）均与原文一致；sub_77CF4B18 重命名 sprintf、断点打循环外注意点亦一致。原文未标版本，--clear 不设；无 sources 字段，无竞赛名称。未实测复现。
url: /docs/mobile/android/mobile-android-sign-so-native-md5-calculate-generator-sig-dynamic-break/
draft: false
kb_aliases:
- GeneratorSIG
- nativeGeneratorSig
- MD5_Calculate
- release_sig.so
- SigEntity 签名
- App 签名 SO 逆向
- so 层 MD5 签名
---

## 一句话结论

抓包看到请求里 32 位十六进制的 `sig`（像 MD5）→ JEB 搜 `sig`/`SigEntity` 找到 `generatorSig()`：静态块 `System.loadLibrary("release_sig")`、真正算法是 native 方法 `nativeGeneratorSig` → IDA 打开 `librelease_sig.so`，在 Exports 里搜到 `Java_com_meitu_secret_SigEntity_nativeGeneratorSig` → 跟进 `GeneratorSIG` 看到拼串后调用 `MD5_Calculate`（内部 `MD5_Init/MD5_Update/MD5_Final` + `sprintf("%x")` 出 32 位 hex）→ 动态调试在 `MD5_Calculate` 调用点断下，R0 指向明文串、返回后结果即密文 `7d12ef85fa0c66c7a549d8cd9336f22c`，与 md5(明文) 对拍一致。

## 原理

- 抓包特征：请求里 `sig` 为 32 位十六进制字符串 → 先假设 MD5（或同类哈希）。
- JEB 静态定位：在字节码里搜 `sig`/`sig=`；`SigEntity` 类有 `sig`、`sigTime`、`sigVersion` 字段，静态块 `System.loadLibrary("release_sig")`；`generatorSig(String arg3, String[] arg4, String arg5, Object arg6)` 把 `arg4` 的每个字符串 `getBytes()` 后调用 `SigEntity.nativeGeneratorSig(arg3, v1, arg5, arg6)`——native 方法在 Java 层无实现体（`public static native SigEntity nativeGeneratorSig(...)`），算法必在 so 里。
- IDA 静态分析：`librelease_sig.so`（armeabi-v7a）Exports 中有 `Java_com_meitu_secret_SigEntity_nativeGeneratorSig`（及 `...Old`）。该 JNI 函数里：`JNIEnv::GetArrayLength` 遍历数组、`sub_32678`/`push_back` 收集字符串、`std::sort` 比较，再依次拼入 `SECRET_KEY` 与固定串 `"Tw5AY783H@EU3#XC"`，最后 `MD5_Calculate(v20, *(v20-3), &v5)` 对拼好的明文做哈希，循环 `sprintf("%x", ...)` 输出 32 位 hex。
- `MD5_Calculate` 伪代码：`MD5_Init(&v12); MD5_Update(&v12, v4, v3); MD5_Final(&v12, &v14);` 然后按字节 `sprintf("%x", v6[1] >> 4)` / `sprintf("%x", v10 & 0xF)` 压成十六进制串。
- 动态验证（IDA remote ARM Android debugger）：在 `MD5_Calculate` 的调用点（`BL _Z13MD5_CalculatePKcjPc`）下断，ARM 调用约定 R0–R3 传参、R0 可作返回值——断下后 R0 指向明文：
  `update/h5_zip01108985730222.1.02.2056.9.5MTAccountWebUIqA#QH=M+Ns&q+Z&J1561214990711Tw5AY783H@EU3#XC`
  （在寄存器窗口对 R0 右键 Jump 即可到该内存查看）。执行完 `MD5_Calculate` 后，结果缓冲区得到密文字符串 `7d12ef85fa0c66c7a549d8cd9336f22c`，把明文做 md5 结果相同 → 算法确认。
- 调试小坑：`sub_77CF4B18` 被重命名 `sprintf`，但它被 MD5 输出循环反复调用，断在循环内会一直命中断点；把断点打在循环外的调用点后 F9 直达即可。

## 触发条件

- Android App 请求带 32 位 hex 形式的签名参数（`sig`/`sign` 等），可抓包。
- 签名逻辑在 native so 且未做强混淆/加密字符串（能静态追到 `MD5_Calculate`）。
- 可拿到 apk 与 `lib*.so`，并可用 IDA + 动态调试器（android_server / 模拟器 / 真机）下断。

## 利用步骤

1. 抓包看 `sig` 形态（32 hex）→ 初步判为 MD5。
2. JEB 搜 `sig` → 找到 `SigEntity` 类 → 看 `generatorSig` → 发现 `System.loadLibrary("release_sig")` 与 `nativeGeneratorSig(...)` 声明。
3. IDA 打开 `librelease_sig.so`，Exports 搜 `Java_com_meitu_secret_SigEntity_nativeGeneratorSig` → 进入 `GeneratorSIG`，看清拼串顺序（参数串 + `SECRET_KEY` + 固定串）与 `MD5_Calculate` 调用。
4. 动态调试：在 `MD5_Calculate` 调用点下断 → R0 指向明文 → 右键 Jump 读明文；执行后读返回缓冲区密文。
5. 用 Python `hashlib.md5(plaintext).hexdigest()` 与密文对拍（原文用在线 MD5 站验证一致），确认签名 = MD5(明文)。

## PoC

```python
import hashlib
plain = b"update/h5_zip01108985730222.1.02.2056.9.5MTAccountWebUIqA#QH=M+Ns&q+Z&J1561214990711Tw5AY783H@EU3#XC"
print(hashlib.md5(plain).hexdigest())
# 7d12ef85fa0c66c7a549d8cd9336f22c
```

## 变体与关联

- 同类「Android 签名定位/逆向」卡见 [[mobile-android-sign-secretkeyspec-hook-native-getsignfromjni-locate]]（hook SecretKeySpec + JNI 导出定位）、[[mobile-android-native-so-getsign-xor-devid-smiletozz-md5]]（JNI getSign 异或设备 ID 后 MD5）、[[mobile-android-appinfo-header-visitor-sign-objection-method-trace]]（请求头 visitor_sign=MD5 拼接串）。
- ARM 调用约定（R0–R3 传参、R0 返回）与「断点打在循环外」是 so 动态调试的通用注意点。
- 若 so 符号被 strip，可在 JNI 注册表/`JNI_OnLoad` 或字符串 xref 处定位入口。

## 检测与防御

- 服务端不要只校验客户端算出的静态 sig：加 nonce/时间戳/服务端下发盐、风控校验与频率限制。
- 客户端：so 加壳/符号剥离/字符串加密/OLLVM、反调试与反模拟器；核心密钥不放客户端常量。
- 检测（对 App 安全）：分析者视角即上述 IDA 远程调试与字符串跟踪特征；企业侧可检测设备调试状态与 Frida/IDA 端口。
