---
id: mobile-android-package-hook-locate-crypto-burp-transparent
title: App 通信加密定位：hook 包名下全部类的方法观察参数/返回值定位加解密与签名函数，再导出到 Burp 透明加解密
type: scenario
domain: mobile
path: mobile/android
technique: android-package-wide-method-hook-crypto-locate-rpc-burp-transparent
tags:
- android
- frida
- hook
- crypto
- protocol
- burp
- rpc
- aes
- md5
- traffic
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1223
  verified_at: '2026-12-14T06:24:59+08:00'
  notes: 已对照原文全文与全部17张图核对；包名全量hook定位encrypt与EncoderByMd5、Finds查看static方法与Context参数、手写适配脚本经HTTPDecrypt导出Burp透明加解密的流程与图01-17一致；原文包名类名已打码，卡片无真实应用标识
url: /docs/mobile/android/mobile-android-package-hook-locate-crypto-burp-transparent/
draft: false
kb_aliases:
- 包名全量 hook 定位加密
- class enum 定位加解密函数
- 快速定位 App 加解密入口
- 导出 App 方法到 Burp
- 通信协议快速加解密
---

## 一句话结论

抓包发现请求体、签名头与响应体都被加密而算法未知时，不必先逆源码：把应用包名下的所有类、所有方法统一 hook，操作 App 触发一次业务动作（如注册），按调用参数与返回值特征（明文进/Base64 密文出、固定串+时间戳进/32 位 MD5 出、密文进/JSON 明文出）即可定位 encrypt/decrypt/sign 方法；再把这些方法经 RPC 暴露给 Burp 插件，让 Burp 直接调用 App 进程内的原函数做透明加解密与重签，跳过算法还原和插件自写。

## 原理

- 加解密与签名函数必然在业务动作执行时被调用，而且入参与返回值有明显特征：请求加密方法的入参是 JSON/表单明文、返回值是 Base64 或十六进制密文；签名方法的入参含固定 key 片段与时间戳、返回值是定长 MD5 风格串；响应解密方法入参是密文、返回 JSON 明文。因此"先触发、再观察"比静态逆算法快得多。
- Android 应用通常把业务类集中在应用包名下（com.<厂商>.<产品> 前缀），对包名下全部类做 class enumeration 并对每个类的所有 overload 下 hook，可以在完全不知道类名/方法名的情况下覆盖候选函数集合；日志里再按方法名（encrypt/decrypt/sign/MD5）与参数类型（String、Context）收敛。
- 定位到方法后无需理解算法：把方法注册为 RPC（如 Frida 的 rpc.exports + 本地 HTTP 服务），Burp 插件把报文中的密文/明文转发给脚本，脚本在 App 进程内调用原方法并返回结果，插件回填到报文——本质是把 App 内的函数当作加解密 oracle。
- 方法类型决定调用方式：静态方法直接 `Java.use(类名).方法(...)`；实例方法需先拿到实例（Java.choose 或构造）。参数中出现 `android.content.Context` 时，可用 `Java.use('android.app.ActivityThread').currentApplication().getApplicationContext()` 构造该参数。
- 签名方法同理暴露给插件：若服务端只校验签名与时间戳/报文的一致性而不校验时间窗，插件按同一方法重算即可让任意改包通过签名校验。

## 触发条件

- 能对 App 动态调试（Frida/注入框架可用，应用已脱壳或未加固到阻止 hook）。
- 加解密/签名逻辑位于 Java/Kotlin 层可被 hook（纯 native 实现时需先定位 so，本手法不直接适用）。
- 存在可重复触发的业务动作（注册、登录、下单等）用于观察函数调用。
- 抓包能看到加密特征，但算法与入口未知。

## 利用步骤

1. 抓包确认加密点：请求体密文、签名头（如 Code + timestamp）、响应体密文。
2. 获取应用包名，对包名下所有类的方法批量 hook（类 hook 工具填包名；或 Frida `Java.enumerateLoadedClasses` 过滤包名前缀后逐个类 hook 全部 overload），等待枚举完成。
3. 清空日志，操作 App 完成一次业务动作，在 hook 日志中查找：入参为明文、返回 Base64/hex 的 encrypt；入参含固定串与 timestamp、返回 32 位串的签名方法；入参为密文、返回 JSON 的 decrypt。
4. 查看目标类的方法签名，确认参数类型与静态/实例属性；参数含 Context 等对象时构造之。
5. 将目标方法导出为 Burp 可调用的 RPC 接口（静态方法用 static 脚本模板，实例方法用 instance；多参数需手写适配）。
6. 在 Burp 中对密文字段调用 decrypt 得到明文，改包后调用 encrypt 回填密文；签名头用同一接口按固定 key+timestamp 重算。可开启整包 body 自动加解密或按字段调用。
7. 若服务端返回签名错误（如 code 90000 Code不正确），核对签名入参拼接顺序与时间戳来源后重试。

## PoC

无独立可运行 PoC（原文脚本为工具生成、界面截图）。等价核心形态：

```javascript
// Frida 侧：由包级 hook 定位到类 com.example.app.EncryptUtil（静态方法，两个参数）
Java.perform(function () {
  var ctx = Java.use('android.app.ActivityThread')
                 .currentApplication().getApplicationContext();
  rpc.exports = {
    encrypt: function (plain) {
      return Java.use('com.example.app.EncryptUtil').encrypt(ctx, plain);
    },
    decrypt: function (cipher) {
      return Java.use('com.example.app.EncryptUtil').decrypt(ctx, cipher);
    }
  };
});
```

Burp 侧：请求体密文 → decrypt → 明文；改包后 → encrypt → 密文；Code=MD5(固定 key + timestamp) 由同一接口生成。

## 变体与关联

- 已知类名/方法名时可直接反射并经 RPC 复用，见 [[mobile-android-xposed-rpc-reuse-app-crypto-signer-burp-plaintext]]。
- 已知混淆字段名、从数据汇聚点栈回溯生产者，见 [[mobile-android-collection-put-stack-trace-field-locate]]、[[mobile-android-okhttp-addheader-stack-native-sign-locate]]。
- 登录 Code 签名与 Burp 自动重签、配合爆破，见 [[mobile-android-login-codesign-md5-burp-auto-resign]]。
- 小程序侧同类"协议逆向 + Burp 透明加解密"流程，见 [[mobile-miniprogram-sm-crypto-protocol-burp-transparent]]。

## 检测与防御

- 加固、反调试/反 Frida、加解密下沉 native 并混淆符号、白盒密码，提高 hook 与定位成本（不能根治）。
- 服务端校验时间窗与 nonce 防重放，签名覆盖完整报文摘要而非仅时间戳。
- 不要把固定 key/固定 IV 硬编码在客户端；服务端应对异常高频、参数突变请求做风控。
