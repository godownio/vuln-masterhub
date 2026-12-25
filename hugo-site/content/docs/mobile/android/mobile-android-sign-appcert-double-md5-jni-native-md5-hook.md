---
id: mobile-android-sign-appcert-double-md5-jni-native-md5-hook
title: 加固新闻 App sign 逆向：脱壳定位 JNI 后二次 MD5 以 APK 应用签名（getAppSign）为盐，hook 原生 md5::update 验证拼接
type: scenario
domain: mobile
path: mobile/android
technique: android-sign-appcert-double-md5-native-md5-hook
tags:
- android
- reverse
- unpacking
- jadx
- ida
- frida
- native
- md5
- sign
- jni
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1078
  verified_at: '2026-12-11T23:20:09+08:00'
  notes: 已对照原文与核心图13-28核对：SignManager.getSign 为 native 三参方法（图13）、HttpRequestEntity 生成 UUID account 与毫秒 timestamp 并调用 getSign（图15）、IDA 中 FindClass LogShutDown 回调 getAppSign 后 md5+toUpperCase 再拼接 account+token+timestamp 二次 md5+toUpperCase（图17-21）、libwtf.so 中 md5::update 偏移 0x43834（图23）、Frida 与抓包结果一致（图24-26）；独立复算 md5(F2FD87D83151721B48E869DBFF113AC8+account+timestamp) 得 F07C7F16FD8B8B4545F7BF45824EA10F 与抓包一致
url: /docs/mobile/android/mobile-android-sign-appcert-double-md5-jni-native-md5-hook/
draft: false
kb_aliases:
- 应用签名盐 sign
- getAppSign MD5 二次哈希
- SignManager.getSign 逆向
- 原生 md5 update hook
- 加固 App 请求 sign 复现
---

## 一句话结论

登录请求带 `sign` 的加固新闻类 App，可先用 fundex 在设备上脱壳拿到真实 dex，jadx 搜 `sign` 定位到 Java 层 `SignManager.getSign`（JNI），IDA 分析对应 so 后确认 `sign = MD5( MD5(getAppSign()).upper() + account + token + timestamp ).upper()`——其中 `getAppSign` 是 native 通过 JNI 回调 Java 静态方法取得的 **APK 应用签名串**（不是硬编码盐），account 为随机 UUID、timestamp 为毫秒时间戳；再用 Frida hook Java 方法与原生 `md5::update` 打印待哈希明文核对拼接顺序，Python 复现出的 sign 与抓包一致。

## 原理

- **为什么先脱壳**：数字壳把业务 dex 加密保存、运行时解密加载，磁盘上的 dex 只有壳代码，jadx 直接搜业务字符串无结果；fundex 类工具在设备上启动目标 App 并 dump 内存中已加载的 dex，得到可反编译的真实代码。
- **定位签名点**：在脱壳后的 dex 中全局搜 `sign` 命中少量结果，排除第三方 SDK 后找到请求组装处 `this.sign`，回溯到 `getSign`，继续跟进到 `SignManager.getSign(String, String, String)`，此时发现是 `native` 方法，转入 so 分析。
- **native 逻辑**（IDA 反编译）：`getSign` 先通过 JNI 查找 `LogShutDown` 类并调用其静态方法 `getAppSign()` 取得应用签名串；对签名串做 MD5（`md5::update` + 结果转大写）得到 `appsignMd5result`；再按 `appsignMd5result + account + token + timestamp` 顺序拼接，第二次 MD5 并转大写，即最终 `sign`。
- **为什么"盐"在代码里找不到**：签名用的固定量来自 App 自身的签名证书（`PackageManager` 取 signatures 后格式化），每个签名证书/构建固定，但攻击者同样可以在自己设备上取到或 hook 到，因此并不构成秘密；它的作用只是提高静态分析门槛。
- **二次 MD5 的意义**：第一次 MD5 把任意长度的应用签名规整为 32 位大写串，第二次把该串与动态参数一起哈希，服务端用同样算法校验完整性。
- **动态验证方法**：hook `SignManager.getSign` 打印三个入参（确认 account/token/timestamp 语义）；hook `LogShutDown.getAppSign` 确认返回值固定；在 IDA 中经"视图→打开子视图→详细地址"取得 `md5::update` 的偏移，用 Frida `Interceptor.attach(base + offset)` 打印 `args[1].readCString()`，直接观察每次哈希的明文，静态分析与动态输出互相印证。

## 触发条件

- 目标 App 请求带 `sign` 且服务端强校验（改动即失效）；
- APK 有壳，需要能在 root 设备/可调试环境运行脱壳工具与 Frida；
- 签名逻辑在 native 层但未做高强度混淆，能定位 `getSign` 与哈希函数；
- 服务端没有额外的设备指纹/一次性 nonce 绑定（否则离线复现只能解决部分校验）。

## 利用步骤

1. 抓包对比多次请求，确认 `sign` 存在且随请求变化；定位携带它的登录/业务接口。
2. 反编译发现数字壳后，用 fundex 在设备上脱壳，`adb pull` 拉取 dump 出的 dex，全部拖入 jadx。
3. 全局搜 `sign`（或参数键名），排除第三方 SDK，找到 `this.sign` → `getSign` → `SignManager.getSign`（JNI）。
4. Frida hook Java 层 `SignManager.getSign` 确认三个参数分别对应 account（随机 UUID）、token（未登录为空）、timestamp（毫秒时间戳）；同时定位 UUID/时间戳生成位置。
5. 从 APK 或设备取出对应 `lib*.so`，IDA 搜索 `getSign`，还原调用 `getAppSign` → MD5 → 拼接 → MD5 的流程。
6. hook `LogShutDown.getAppSign` 打印返回值，确认应用签名串固定。
7. 在 IDA 取 `md5::update` 偏移，Frida hook 打印 `args[1].readCString()`，确认实际参与哈希的拼接串与静态分析一致。
8. 用 Python 按两级 MD5 复现 sign，与抓包值比对；一致后即可构造任意请求（配合账号/会话测试）。

## PoC

```javascript
// Frida：确认 JNI 入参语义与返回值
Java.perform(function () {
    var SM = Java.use('cn.thecover.lib.common.manager.SignManager');
    SM.getSign.overload('java.lang.String', 'java.lang.String', 'java.lang.String')
        .implementation = function (a, b, c) {
            console.log('account=', a, 'token=', b, 'ts=', c);
            var r = this.getSign(a, b, c);
            console.log('sign=', r);
            return r;
        };
    var LS = Java.use('cn.thecover.lib.common.utils.LogShutDown');
    LS.getAppSign.implementation = function () {
        var r = this.getAppSign();
        console.log('appSign=', r);
        return r;
    };
});

// Frida：hook 原生 md5::update（偏移由 IDA 取得，随 so 版本变化）
function hook_md5_update() {
    var base = Module.findBaseAddress('libwtf.so');
    Interceptor.attach(base.add(0x43834), {
        onEnter: function (args) {
            console.log('md5 input=', args[1].readCString());
        }
    });
}
```

```python
import hashlib

app_sign = "A262FA6ED59F60E49FD49E205F68426D"        # getAppSign hook 取到
account = "2d5c37ea-c2ef-4453-a87a-103610a90b53"     # UUID.randomUUID()
token = ""                                           # 未登录为空
timestamp = "1735787896808"                          # System.currentTimeMillis()

salt = hashlib.md5(app_sign.encode()).hexdigest().upper()
sign = hashlib.md5((salt + account + token + timestamp).encode()).hexdigest().upper()
print(sign)   # 与抓包 sign 一致
```

## 变体与关联

- 变体：盐不是应用签名而是 so 内硬编码常量时，静态读 `NewStringUTF` 或 hook 取返回值即可，见 [[mobile-android-blackdex-tencent-packer-hook-bmz-native-md5-key-sign]]（加固新闻 App + native 硬编码 MD5 key）。
- 变体：没有符号/混淆严重时，搜参数键名或 hook `SecretKeySpec`/最终哈希函数对拍，见 [[mobile-android-sign-secretkeyspec-hook-native-getsignfromjni-locate]]、[[mobile-android-native-so-getsign-xor-devid-smiletozz-md5]]。
- 关联：脱壳环节见 [[mobile-android-360-hardening-fundex-lsposed-dump]]；MD5 拼接式签名与自动重签见 [[mobile-android-login-codesign-md5-burp-auto-resign]]；原生哈希 hook 对拍思路亦见 [[mobile-android-flutter-sign-blutter-md5-sink-hook]]。
- 边界：应用签名随签名证书/构建变化，so 偏移随版本变化；若服务端绑定设备指纹或一次性 nonce，仅复现 sign 不足以重放。

## 检测与防御

- 客户端：不要把 APK 签名当作秘密盐——它可被任何持有该 APK 的人取得；签名算法应使用服务端下发/协商的密钥，并加入设备绑定与完整性校验；对关键 JNI 方法做控制流混淆。
- 服务端：签名必须叠加一次性 nonce、时间窗与频率限制，避免"固定盐 + 明文参数 + MD5"被离线复现后任意重签。
- 检测视角：脱壳/hook 需要注入目标进程，可用 ptrace 自检、扫描 frida-agent 特征、检测调试状态提高成本。
