---
id: mobile-android-sign-java-autodump-jni-env-fix-native-base64-sha1
title: App 请求 sign 逆向：Java 算法自吐定位签名入口 + Hook 重载方法取明文 + IDA 修正 JNIEnv* 分析 so + native offset hook 验证 base64/SHA1 链
type: scenario
domain: mobile
path: mobile/android
technique: android-sign-java-autodump-jni-native-offset-verify
tags:
- android
- reverse
- frida
- sign
- jni
- native
- ida
- base64
- sha1
- proxy-detection
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1104
  verified_at: '2026-12-13T02:10:25+08:00'
  notes: 已对照原文与全部29张图核对；sign链SHA1(base64(明文+固定密钥))与抓包逐字符一致，已把76字节密钥修正为64字节（76为IDA栈缓冲区大小）；图21控制台模块名显示excallibtre.so，与正文libtre.so略有出入，不影响手法
url: /docs/mobile/android/mobile-android-sign-java-autodump-jni-env-fix-native-base64-sha1/
draft: false
kb_aliases:
- 算法自吐脚本定位 sign
- Hook 重载方法取签名明文
- MhRequestUtil.a 重载 hook
- JNIEnv* 参数修正
- libtre.so sign 分析
- native 函数 offset hook 验证
- base64 + SHA1 签名链
- http.proxyHost 代理检测
---

## 一句话结论

面对登录接口带 `sign`、系统代理抓不到包的 App，先用 VPN 模式代理绕过 `System.getProperty("http.proxyHost")` 代理检测完成抓包；再 hook Java 重载方法（如 `a(Map, boolean, boolean)`）dump 出待签名明文并回 jadx 追到 JNI 方法 `TreUtil.sign`；对 `.so` 用 IDA 分析时把首参类型修正为 `JNIEnv*` 才能看清 JNI 调用，可见其把明文与 64 字节硬编码密钥拼接后 base64 编码再 SHA1；按函数偏移 hook 内部 base64/SHA1 函数、并用在线工具复算，SHA1 结果与抓包 `sign` 逐字符一致，签名链确认为“排序参数串 + 固定密钥 → base64 → SHA1 → hex”。

## 原理

- **系统代理为什么失效**：应用在 Java 层读取 `System.getProperty("http.proxyHost")`/`http.proxyPort` 判断是否配置了 HTTP 代理，命中就直接 `return` 跳过联网逻辑；系统代理只改应用层属性，因此必然被抓到。VPN 模式代理工作在 HTTP 之下，不会设置该属性，既能抓到包又不触发这项检测。
- **算法自吐的定位价值**：混淆后的 App 里直接搜代码成本高，但签名/设备指纹最终要落到 `MessageDigest`/`Mac`/`Cipher`/Base64 等标准 API；脚本 hook 这些 API 并打印调用栈（“自吐”）可一次列出 Java 层加密调用点及其归属（本例先暴露了 `DeviceUtil` 计算 `device_id` 的 MD5 调用栈），再回 jadx 按关键词精读真正的 `sign` 组装点。
- **hook 前先确定重载**：同名方法可能有多个重载，Frida 不允许含糊调用；不传 `.overload(...)` 时运行报错会把可用参数签名（如 `java.util.Map`、`boolean`、`boolean`）列出来，照着写即可精确拦截并拿到返回值——本例返回值就是拼接好的待签名明文串。
- **待签名明文的构成**：明文由参与签名的键值对按 key 升序排序后以 `k=v&` 拼接（调用参数 `false,false` 表示不做 URL 编码、不转小写），键名经过一层 `Util.g` 过滤。
- **JNI 入口与 IDA 类型修正**：Java native 方法对应 `Java_<包名下划线化>_<类>_<方法>` 导出函数；IDA 默认给的首参是普通整数，导致 `GetStringUTFChars(x)` 一类调用被解析成无意义指针运算。把首参类型改成 `JNIEnv*` 后，IDA 能识别 JNI 函数原型，反编译结果立刻可读。
- **静态假设 + 动态对拍**：类型修正后的反编译直接给出完整链——`strcpy` 一个硬编码常量串（固定密钥）、`GetStringUTFChars` 取 Java 明文、`strcat` 拼接后调用 base64 编码，再进 `SHA1Input/SHA1Result`、转 hex、`NewStringUTF` 返回。再在 so 里定位 base64 编码函数的偏移，hook 打印入参/返回值，与抓包 sign 对比即可确认，不必完整还原控制流。
- **base64 的确认方式**：编码函数的入参是“排序后的参数串 + 固定密钥”，输出用在线 base64 解码即可还原；字母表是标准 `A-Za-z0-9+/`（so 中常量表可查），说明没有自定义替换。
- **SHA1 的确认方式**：把 base64 输出喂给 SHA1 在线工具，得到的 40 位 hex 与抓包 `sign` 完全一致，算法与顺序至此确认。
- **边界**：原文完成的是算法识别与对拍验证，未写离线批量重签脚本；但固定密钥硬编码在 so 中、参数排序规则可见，理论上可完整离线复刻签名。

## 触发条件

- 目标 App 的登录/业务请求带 `sign` 等签名参数，改包后服务端校验失败。
- 系统代理抓包失败，且 jadx 搜索 `getProperty` 可见 `http.proxyHost` 代理检测；设备可用 VPN 模式代理（或透明代理）抓包。
- APK 可反编译（jadx），关键 `.so` 未加壳/未重度混淆，Frida 可注入。
- 签名逻辑为客户端可离线复刻的对称链（拼接 + 标准哈希/编码），无服务端一次性 nonce/挑战值。

## 利用步骤

1. 复现抓包失败：系统代理指向抓包工具后登录无请求；jadx 全局搜 `getProperty`，确认应用检测 `http.proxyHost`/`http.proxyPort`，检测命中即提前返回。
2. 改用 VPN 模式代理（如基于 VpnService 的抓包 App/客户端）后重新登录，抓到携带 `sign` 的请求及同组参数（设备信息、`nonce`、`timestamp` 等）。
3. 运行 Java 算法自吐脚本 hook 常见加密/编码 API 并打印调用栈，执行一次登录，观察 Java 层加密调用点及其归属（本例暴露了 `DeviceUtil` 计算 `device_id` 的 MD5 调用栈，同时确认签名不在 Java 层直接计算）。
4. jadx 打开 APK，搜索 `sign`，找到形如 `map.put("sign", TreUtil.sign(a(map, false, false)))` 的组装点，下拉查看 `a(...)`：按 key 升序排序、过滤键名后拼成 `k=v&` 串。
5. 写 Frida hook：先不带 `.overload` 触发报错拿到参数签名，再按 `.overload('java.util.Map','boolean','boolean')` 拦截 `a`，打印其返回的明文串（即参与签名的参数串）。
6. 确认 `TreUtil.sign` 是 native 方法；从 APK 中取出对应 `.so`（本例 `libtre.so`），IDA 打开并搜索 `sign` 导出函数。
7. 在 IDA 中把该函数首参类型改为 `JNIEnv*`，识别 `GetStringUTFChars`、`strcpy/strcat` 拼接硬编码密钥、base64 编码、`SHA1Input/SHA1Result`、hex 转换等调用，得出“排序参数串 + 固定密钥 → base64 → SHA1 → hex”的完整链。
8. 按 IDA 中的函数偏移写 native hook（`Module.findBaseAddress` + 偏移），hook base64 编码函数打印入参/返回值；将 base64 输出用在线工具做 SHA1，结果与抓包 `sign` 对比一致即完成确认。
9. 若需离线复刻：从反编译中抄出硬编码密钥、确认参数排序规则，按 `hex(SHA1(base64(参数串 + 固定密钥)))` 生成签名，再做重放验证。

## PoC

Java 层 hook 重载方法取签名明文（原文形态）：

```javascript
function hook_a() {
    Java.perform(function () {
        var MhRequestUtil = Java.use("com.maihan.tredian.net.MhRequestUtil");
        MhRequestUtil.a.overload('java.util.Map', 'boolean', 'boolean').implementation = function (a1, a2, a3) {
            var ret = this.a(a1, a2, a3);
            console.log("sign plaintext -> " + ret);
            return ret;
        };
    });
}
setImmediate(hook_a);
```

native 内部函数 offset hook（打印 base64 入参与返回值，偏移按目标 so 实际调整）：

```javascript
function hook_base64() {
    var base = Module.findBaseAddress("libtre.so");
    Interceptor.attach(base.add(0x13B4 + 1), {
        onEnter: function (args) { console.log("plain  ->", args[0].readCString()); },
        onLeave: function (retval) { console.log("base64 ->", retval.readCString()); }
    });
}
setImmediate(hook_base64);
```

原文抓到的待签名明文形态（节选字段）：

```text
android_id=...&app_ver=...&channel=...&device_id=...&nonce=...&timestamp=...
```

签名链复算骨架（明文 + 硬编码密钥拼接后 base64，再 SHA1 取 hex）：

```python
import base64, hashlib

raw = "<排序后的参数串>" + "<so 中硬编码的固定密钥>"
sign = hashlib.sha1(base64.b64encode(raw.encode())).hexdigest()
# sign 应与请求体中的 sign 字段逐字符一致
```

说明：原文在真机（Pixel 2 + App 2.6.6 环境）上完成 hook 与对拍，截图确认 base64 可解码、SHA1 结果（40 位 hex）与请求 sign 完全一致；未写离线批量重签脚本，未复跑本文档中的复算骨架。

## 变体与关联

- 变体（定位）：算法自吐可换成在 OkHttp `addHeader` 打 Java 栈、或在 `JNI_OnLoad`/`RegisterNatives` 处 dump 动态注册表；IDA 侧也可用脚本批量恢复 JNIEnv 类型。
- 变体（验证）：静态假设之外，可对内部函数做入参/输出对拍（与本地 `hashlib` 比较），或直接 hook JNI 导出函数拿到签名输入输出做黑盒重放。
- 变体（抓包）：若 VPN 模式代理也触发接口名/`getprop` 检测，可叠加 iptables 透明转发（不创建 tun/ppp 接口）。
- 关联：[[mobile-android-sign-secretkeyspec-hook-native-getsignfromjni-locate]]（SecretKeySpec + so 字符串交叉引用定位签名）、[[mobile-android-native-sign-hash-identify-differential-md5-fixed-suffix]]（native 哈希对拍识别）、[[mobile-android-app-proxy-vpn-detection-bypass-transparent-proxy]]（系统代理/VPN 检测的分层绕过）、[[mobile-android-okhttp-addheader-stack-native-sign-locate]]（请求头堆栈定位 native 签名）。
- 边界：强反 Frida、so 加壳或字符串加密会阻断 IDA 定位；固定串为运行时解密时需先找到解密点；签名若绑定服务端 nonce/设备密钥，离线复刻不可行。

## 检测与防御

- 检测：Frida 注入特征（maps/端口/线程名/TracerPid）；`http.proxyHost` 检测只能拦住系统代理，需配合接口名、证书固定与 native 网络栈检测；同一账号短时间出现时间戳连续且可预测的签名请求。
- 防御：签名密钥与算法放服务端或安全环境，客户端只持有不可导出派生凭证；引入服务端一次性 nonce/挑战值参与签名，使离线复刻失效；关键逻辑 native 化并做混淆/反调试/完整性校验。
- 加固：so 字符串加密与 OLLVM 控制流平坦化可提高 IDA 分析成本；JNI 方法改动态注册并隐藏导出符号，增加定位难度。
