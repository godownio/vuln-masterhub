---
id: mobile-android-native-fixed-key-sorted-params-md5-sign-replay
title: 客户端 API 签名 = 排序参数串 + &key= + native .so 固定密钥的 MD5 大写：IDA 取 key 后离线复算调用接口
type: scenario
domain: mobile
path: mobile/android
technique: android-native-fixed-key-sorted-param-md5-sign
tags:
- android
- sign
- md5
- native
- jni
- ida
- reverse
- api-replay
- mobile
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V947
  verified_at: '2026-11-18T03:41:27+08:00'
  notes: 已对照原文核对：okhttp interceptor 对公共参数 f=android/v=版本/weixin/time 与业务参数计算 sign；算法为参数名排序、跳过 null/空值拼 k=v&、追加 &key=+密钥、replace(" ","") 后 MD5 并 toUpperCase；密钥经 ZDMKeyUtil.b()→native getDefaultNativeKey() 来自 lib_zdm_key.so 固定常量（原文逆向后为固定值，卡内以 apr1$... 脱敏占位）；main() 以 f/v/weixin=1/当前 time 复算 sign 后重放 /personal_data/info/ 成功获取手机号/收货地址/生日，与卡一致。未验证点：原文未展示完整 .so 反汇编截图与完整密钥字面量；服务端“时间窗口”为合理推断；PoC 未本机复跑；App 版本 9.9.10 为环境版本未填 affected_versions。dedup 候选为两端盐/TreeMap 盐/框架 hook 定位等不同算法形态，非同链。
url: /docs/mobile/android/mobile-android-native-fixed-key-sorted-params-md5-sign-replay/
draft: false
kb_aliases:
- Android sign 逆向复算
- native 固定 key 签名
- okhttp interceptor sign
- 排序参数 MD5 大写签名
- IDA 提取 .so 密钥
- 客户端签名重放
---

## 一句话结论

当 App 的请求签名是「参数按 key 字典序拼成 `k=v&k=v`，末尾追加 `&key=` 加一个密钥，再 MD5 并转大写」，而该密钥由 JNI 从 `lib*.so` 的 `getDefaultNativeKey` 返回且为固定值时，逆向 .so 读出该常量即可在本地完全复算任意请求的 sign，配合窃取或已有的会话 Cookie 直接重放接口。

## 原理

- **签名是纯客户端逻辑**：okhttp 拦截器统一给请求公共参数（如 `f=android`、`v=版本`、`weixin`、`time=毫秒时间戳`）与业务参数计算 `sign`。算法：把参数名排序，按非空参数拼接 `key=value&...`，追加 `&key=` + 固定密钥，去掉空格后 MD5，输出大写十六进制。
- **密钥在 native 层但仍是静态常量**：Java 侧 `ZDMKeyUtil.b()` 通过 `System.loadLibrary("lib_zdm_key")` 调用 native `getDefaultNativeKey()`；IDA 打开 .so 可见该函数直接返回一段固定字符串（本例形如 `apr1$...$...` 的常量），不依赖设备、不依赖服务器协商。
- **为什么可离线复算**：算法、参数顺序、公共参数、密钥全部可从 APK/native 库静态获得；唯一动态量是 `time`，攻击者自己生成即可。服务端只校验 sign 与时间窗口，无法区分请求来自 App 还是脚本。
- **与窃取 Cookie 的衔接**：签名只保证参数未被篡改，不绑定设备或会话密钥；因此拿到 Cookie（例如恶意 Wi-Fi 劫持）后，用本地脚本复算 sign 即可冒充受害者调用 `/personal_data/info/` 等接口。

## 触发条件

- API 请求带客户端生成的签名参数，且签名密钥/盐硬编码在 APK 或 native .so 中（非动态协商、非每设备密钥）。
- 能定位签名计算位置：抓包看到 sign 随参数变化、改动任一参数即失败。
- 已具备可用会话（Cookie/Token），或签名本身被用作唯一访问控制。

## 利用步骤

1. 抓取登录后请求，确认公共参数与 `sign`；篡改任一参数观察服务端报签名错误，确认 sign 覆盖全部参数。
2. 在 jadx 中搜 okhttp `Interceptor`/`addHeader`/`sign` 定位统一签名拦截器，读出拼接规则（排序、分隔符、`&key=`、MD5、大写）。
3. 顺着 `ZDMKeyUtil.b()` 进入 JNI，确认 `native getDefaultNativeKey()`，用 IDA 打开 `lib_zdm_key.so`，定位函数返回值，提取固定 key。
4. 用 Java/Python 复刻 `computeSign`：构造公共参数 + 业务参数，排序拼接、追加 key、MD5 大写。
5. 携带窃取/已有的 Cookie 与自算 `time`、`sign` 调用目标接口（如个人信息接口），验证返回手机号、收货地址等数据。

## PoC

签名复算（与原文 Java 逻辑等价的最小实现）：

```java
static String computeSign(Map<String,String> m) {
    List<String> keys = new ArrayList<>(m.keySet());
    Collections.sort(keys);
    StringBuilder sb = new StringBuilder();
    for (String k : keys) {
        String v = m.get(k);
        if (v == null || v.isEmpty()) continue;
        if (sb.length() > 0) sb.append('&');
        sb.append(k).append('=').append(v);
    }
    sb.append("&key=").append("apr1$...固定常量...");   // 从 lib_zdm_key.so 提取
    return md5(sb.toString().replace(" ", "")).toUpperCase();
}
// 公共参数: f=android, v=9.9.10, weixin=1, time=System.currentTimeMillis()
// 之后带上 Cookie 调用 /personal_data/info/
```

## 变体与关联

- 密钥可从 Java 字符串常量、BuildConfig、assets、native .so 静态常量或服务端下发的固定值获得；native 常量只是提高逆向成本，不改变"可离线复算"的本质。
- 与设备绑定密钥（devID/IMEI 参与）相比，固定 key 的利用面最大：换设备、换账号都可用同一套脚本。
- 关联同族卡：Treemap 排序 + 固定盐 + MD5 大写签名卡；BlackDex 脱壳 + hook 定位 native 固定 key 卡；native getSign 异或设备 ID 卡。

## 检测与防御

- 签名密钥改为按会话/设备动态协商（如服务端下发一次性 nonce + 密钥派生），并把设备指纹、时间戳、随机数纳入签名且服务端校验时效与重放。
- 不要把签名当作唯一访问控制；接口仍需服务端会话与权限校验。
- 检测：同一会话在短时间内出现签名正确但设备指纹/UA/IP 不一致的请求；服务端对重放时间窗口收窄并记录异常。
