---
id: mobile-android-flutter-sign-blutter-md5-sink-hook
title: Flutter App 请求 sign 逆向：blutter 恢复 libapp.so 符号 + Frida hook Allocate_MD5SinkStub dump Dart 字符串参数，还原「渠道码+参数 JSON+固定盐」MD5 拼接式
type: scenario
domain: mobile
path: mobile/android
technique: flutter-app-sign-blutter-md5-sink-hook
tags:
- android
- flutter
- reverse
- frida
- blutter
- md5
- signature
- request-forgery
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1047
  verified_at: '2026-12-10T16:40:39+08:00'
  notes: 已对照原文与全部14张图片核对：包名com.yuyuka.billiards、com.stub.StubApp壳、libapp.so/libflutter.so、blutter解析、Allocate_MD5SinkStub_b953c0偏移、hook出android_api_get{"mobile":"..."}NKzK8hNnxNrWooj3并MD5与Burp sign c15050cd...一致均与图相符；盐与拼接顺序一致；无受影响版本未填，正确
url: /docs/mobile/android/mobile-android-flutter-sign-blutter-md5-sink-hook/
draft: false
kb_aliases:
- Flutter sign 逆向
- libapp.so 签名分析
- blutter addNames.py
- Allocate_MD5SinkStub hook
- Dart MD5 sink hook
- Flutter 请求签名还原
---

## 一句话结论

Flutter(AOT) 开发的 Android App 业务代码不在 dex 而在 `libapp.so` 的 Dart 快照里，脱 dex 只能拿到壳；用 blutter 解析快照、把生成的 `addNames.py` 导入 IDA 恢复类/方法名后，搜 MD5 定位到 `Allocate_MD5SinkStub`（MD5 Sink 分配桩），用 Frida hook 它并解析 Dart 的 Tagged 字符串参数打印出进入哈希的明文，即可整体还原出形如 `sign = MD5(channelCode + bizContent 参数串 + 固定盐)` 的请求签名算法，本地可对任意请求重算 sign。

## 原理

- Flutter release 构建把 Dart 业务代码 AOT 编译进 `libapp.so`，Dart 快照中保留了对象布局、类名/函数名与代码偏移等元数据；blutter 按快照格式解析这些元数据，重建符号表并输出 IDA 脚本（`addNames.py`）与 Frida 脚本（`blutter_frida.js`），使剥离符号的 so 可读。
- Dart 标准库 `crypto` 的 MD5 由 MD5Sink 实现，`Allocate_MD5SinkStub_<offset>` 是运行时分配/初始化该 sink 的桩函数；对它下 hook，`onEnter` 时参数就是 Dart 的 Tagged 对象指针，用 blutter 生成的 `getTaggedObjectValue()` 可还原为字符串值，`onLeave` 的返回值即 sink 对象——因此能在"字符串进入 MD5 之前"截获待哈希原文。
- 把截获到的字符串在本地做 MD5，与同期抓包得到的 sign 完全一致，即证明签名公式成立，无需继续逆向汇编逻辑。

## 触发条件

- 目标 Android App 由 Flutter（混合）开发：入口 Activity 继承 `io.flutter.embedding.android.FlutterActivity`，`lib/<abi>/` 下同时存在 `libapp.so` 与 `libflutter.so`。
- 请求带 32 位十六进制 `sign` 参数（盲猜 MD5 的起点），且需要伪造/重放该请求。
- App 加了壳时仍可用此路线绕开壳：业务逻辑本就不在 dex，壳只影响 dex 层分析。

## 利用步骤

1. 抓包（HttpCanary/Burp）确认请求体：sign 为 32 位 hex，请求体为 JSON（含 `channelCode`、`bizContent` 等字段）。
2. jadx 反编译 APK 发现有壳（`com.stub.StubApp` 之类的加固入口）；objection 注入后加载 FRIDA-DEXDump 插件 `plugin dexdump search/dump` 脱 dex。脱出的 dex 反编译后只有壳代码和 `FlutterActivity` 子类——业务逻辑不在 Java 层，转 libapp.so。
3. 确认 Flutter：`MainActivity extends FlutterActivity`；资源目录 `lib/arm64-v8a/` 下找到 `libapp.so`、`libflutter.so`。
4. 用 blutter 解析 `libapp.so`：`python blutter.py <lib目录> <输出目录>`，输出符号、伪代码与 Frida 脚本；把 `output/ida_script/addNames.py` 在 IDA 中对 `libapp.so` 执行，恢复大量 Dart 函数名。
5. 在恢复后的函数列表中搜 `sign`/`MD5`：sign 命中过多时按抓包值形态（32 位）盲猜 MD5，可收窄到 `crypto$src$md5_MD5Sink_ctor`、`Allocate_MD5SinkStub`、`MD5_startChunkedConversion`、`MD5Sink__updateHash` 等少数候选。
6. 修改 blutter 生成的 `blutter_frida.js`：在 `onLibappLoaded` 中对候选地址（如 `Allocate_MD5SinkStub` 偏移 0xb953c0）`Interceptor.attach`，`onEnter` 遍历打印前 N 个 Tagged 参数（用 `getTaggedObjectValue` 解析），`onLeave` dump 返回值；spawn 模式启动 App 逐一 hook 对拍。
7. 命中后控制台出现 `String@0x... = "<channelCode>{<bizContent JSON>}<固定盐>"` 形式的字符串，对其做 MD5 与 Burp 抓到的 sign 比对一致，得到完整公式：`sign = MD5(channelCode + bizContent + 固定盐)`。
8. 用该公式本地重算任意参数组合的 sign，即可构造/改写请求（如把 bizContent 中的手机号替换后重放）。

## PoC

原文 Frida 钩子要点（偏移与 sdk 版本相关，需按目标重取）：

```js
function onLibappLoaded() {
    const fn_addr = 0xb953c0; // Allocate_MD5SinkStub 偏移，blutter 输出中获取
    Interceptor.attach(libapp.add(fn_addr), {
        onEnter: function () {
            init(this.context);
            const numArgs = 6;
            for (let i = 0; i < numArgs; i++) {
                let objPtr = getArg(this.context, i);
                const [tptr, cls, values] = getTaggedObjectValue(objPtr);
                console.log(`${cls.name}@${tptr.toString().slice(2)} =`, JSON.stringify(values, null, 2));
            }
        },
        onLeave: function (retval) {
            dumpArgs(0, retval, 1000); // 自定义 dump 函数，hexdump 返回值
        }
    });
}
```

验证：对 hook 到的字符串 `<channelCode>{"mobile":"..."}<固定盐>` 做 MD5，输出与抓包 sign（如 `c15050cd...ab977`）一致。

## 变体与关联

- `Allocate_*SinkStub` 模式可推广到 SHA1/SHA256（如 `Allocate_SHA1SinkStub` 等）及 HMAC，凡是走 Dart crypto 包的哈希/摘要都能用同样方式在 sink 分配处截获输入。
- 若各版本偏移变化，blutter 每次重新生成符号即可，不需要固定偏移。
- 同一 App 也可以用 blutter 伪代码静态追踪 sign 调用链（从 `HttpClient`/dio 拦截器往下找），Frida 动态 hook 用于快速确认。
- 与 native 层签名逆向（自研 so）不同，本手法针对 Dart AOT 快照；若 dex/so 里都找不到哈希调用，应先确认是否 Flutter 并检查 libapp.so。

## 检测与防御

- 不要把固定盐硬编码在客户端——客户端能还原，固定盐只增加逆向成本不构成安全边界。
- 关键接口的签名使用服务端可验证的 HMAC，密钥不落客户端；或绑定设备指纹/登录态而非仅凭请求参数。
- sign 纳入时间戳、随机数并做服务端防重放与限频，伪造 sign 也无法批量滥用（如短信验证码接口）。
- 对 Flutter 应用增加代码混淆（Dart 符号剥离、快照加密）以提高 blutter 解析成本，但只能提高门槛。

## 参考

无（原文未给出可复用外部参考）。
