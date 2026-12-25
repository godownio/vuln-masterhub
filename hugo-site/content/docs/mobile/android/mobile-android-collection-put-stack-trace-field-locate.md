---
id: mobile-android-collection-put-stack-trace-field-locate
title: Android 混淆协议字段定位：hook HashMap/JSONObject.put 打印 key 与调用栈，按 signature/header 字段名回溯生产者
type: scenario
domain: mobile
path: mobile/android
technique: collection-put-stack-trace-sign-field-locate
tags:
- mobile
- android
- reverse
- frida
- hook
- hashmap
- json
- stack-trace
- signature
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1060
  verified_at: '2026-12-11T03:10:46+08:00'
  notes: 已对照原文与全部20张图片核对；字符串搜索无果后hook HashMap/JSONObject.put打印key与调用栈、attach日志按signature/headerAesKey检索定位到generateSignature与loginByPassword的流程与截图一致；网易易盾加固但无frida检测与原文一致
url: /docs/mobile/android/mobile-android-collection-put-stack-trace-field-locate/
draft: false
kb_aliases:
- HashMap.put 定位签名
- JSONObject.put 调用栈
- 字符串搜索无果定位 sign
- 字段名回溯生产者
- 协议字段定位
---

## 一句话结论

jadx 直接搜 `signature`/`password` 等字段名会命中大量混淆代码、hook 候选方法也找不到真正的生成处时，改为 hook `java.util.HashMap.put` 与 `org.json.JSONObject.put`，打印 key、value 和 `Log.getStackTraceString` 调用栈，触发一次业务请求后在日志里按目标字段名搜索，堆栈会直接给出该字段的生产方法（如 `MSXLocalSignatureStrategy.generateSignature`、`MsxUserApi.loginByPassword`）和完整调用链，再逐个 hook 参数即可还原算法。

## 原理

- Android 业务层组装请求参数/请求头几乎都经过 `HashMap.put(key, value)` 或 `JSONObject.put(key, value)`；这些方法是 JDK/框架类，加固不会混淆它们的签名，Frida `Java.use("java.util.HashMap")` 可直接覆盖。
- 打印调用栈 `android.util.Log.getStackTraceString(java.lang.Exception.$new())` 可以得到“当前 put 是由哪个业务方法调用的”，从而把字段名与生产类绑定；相比静态搜字符串，运行时栈额外给出真实调用方和实际值。
- 输出量很大，所以用 attach 模式把日志重定向到文件，再用 `grep signature` / `grep headerAesKey` 搜索；由于日志中包含完整堆栈，一次请求即可定位多层上游（谁生成、谁放进 header、谁发请求）。
- 加固只保护 dex 的静态形态，运行时类方法最终都会走到这些公共集合类，因此该方法对网易易盾等加固同样有效（前提是 Frida 可注入）。

## 触发条件

- App 有 Java/Kotlin 业务层，签名/加密字段通过 HashMap 或 JSONObject 组装（绝大多数 OkHttp/Retrofit 应用如此）。
- Frida 可注入（无检测或已绕过）；能触发登录/下单等会生成目标字段的操作。
- 有 jadx 可对 dump 出的 dex 复核类名与方法体。

## 利用步骤

1. 脱壳拿到 dex（如 DefineClass hook dump），jadx 反编译；先按常规搜 `signature`、`sign`、`password`，若候选过多无法确认，转入 hook。
2. Frida attach 目标进程，覆盖 `HashMap.put`、`JSONObject.put`（按需加重载签名），每次调用打印 key、value 与调用栈，日志重定向到文件。
3. 在 App 中触发一次登录/业务请求，停止后 `grep -n "signature\|headerAesKey\|password" 日志`。
4. 从命中行向下的堆栈读出生产方法与调用链；在 jadx 中打开该方法，确认参数来源。
5. 对该方法再下 Frida hook 打印入参与返回值，验证静态结论并取得运行时公钥/随机 key 等。

## PoC

```javascript
Java.perform(function () {
  var HashMap = Java.use("java.util.HashMap");
  HashMap.put.implementation = function (k, v) {
    console.log("HashMap.put:", k, v);
    console.log(Java.use("android.util.Log").getStackTraceString(
      Java.use("java.lang.Exception").$new()));
    return this.put(k, v);
  };
  var JSONObject = Java.use("org.json.JSONObject");
  JSONObject.put.overload('java.lang.String', 'java.lang.Object').implementation = function (k, v) {
    console.log("JSONObject.put:", k, v);
    console.log(Java.use("android.util.Log").getStackTraceString(
      Java.use("java.lang.Exception").$new()));
    return this.put(k, v);
  };
});
```

```text
frida -U -p <pid> -l hook_map.js -o map_log.txt
# 触发请求后
grep -n "signature\|headerAesKey\|password" map_log.txt
# 命中堆栈示例：
#   HashMap.put
#   com.x.network.strategy.impl.XXXSignatureStrategy.generateSignature
#   com.x.network.interceptor.DefaultRequestInterceptor.intercept
#   okhttp3.internal.http.RealInterceptorChain.proceed
```

## 变体与关联

- 变体：字段也可能走 `TreeMap.put`（有序签名）、`Bundle.putString`、`JSONObject.optString/putOpt`；按应用实际结构补 hook。
- 变体：签名在 native 层生成时，Java 侧的 put 只能定位到“结果被放入”的位置，继续用 addHeader hook 或 so 侧 hook 追生成点；见关联卡。
- 关联：[[mobile-android-okhttp-addheader-stack-native-sign-locate]]（hook OkHttp addHeader 堆栈定位 native 签名）、[[mobile-android-appinfo-header-visitor-sign-objection-method-trace]]（objection watch 方法 dump 签名输入输出）、[[mobile-android-szfreego-login-rsa-md5-aes-ecb-header-aes-key]]（本方法的产出实例）。
- 差异：本卡利用集合类 put 的公共性 + 运行时调用栈做“字段名→生产方法”定位，不依赖字符串搜索或逐个猜测类名。

## 检测与防御

- 防守方：签名/加密不要依赖客户端可复算的静态算法；服务端做风控与协议签名校验；检测 Frida 注入（端口/线程/内存特征）可提高分析成本。
- 对分析方：hook 公共集合类会显著拖慢 App，按需缩小 hook 条件（只打印目标 key 前缀）并尽快定位后关闭。
