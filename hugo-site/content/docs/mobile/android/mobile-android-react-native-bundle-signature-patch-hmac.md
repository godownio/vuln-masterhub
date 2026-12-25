---
id: mobile-android-react-native-bundle-signature-patch-hmac
title: React Native App 请求签名逆向：解包 index.android.bundle 定位签名函数、补丁回显中间值并复现 HMAC-SHA256
type: scenario
domain: mobile
path: mobile/android
technique: react-native-bundle-signature-reverse
tags:
- android
- react-native
- reverse
- signature
- hmac
- sha256
- bundle-patch
- repack
- request-forgery
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1076
  verified_at: '2026-12-11T23:10:50+08:00'
  notes: 已对照原文全文与13张图片核对；lib下RN特征so、assets/index.android.bundle、签名代码s=t?JSON.stringify(t):空串且c=Date.now()、l=x(s,c)、补丁headers加s并经adb push替换重打包、改包后抓包s回显为{}、x(t,n)=(t+n)经env.signKey带密钥哈希、CyberChef HMAC-SHA256输入{}加时间戳与pmp-signature逐字节一致，均与截图相符；卡内signKey用占位符未复抄；未填affected_versions（原文仅述应用1.1.0，无受影响版本区间）
url: /docs/mobile/android/mobile-android-react-native-bundle-signature-patch-hmac/
draft: false
kb_aliases:
- React Native 签名逆向
- index.android.bundle 分析
- pmp-signature
- RN bundle 补丁
- HMAC-SHA256 请求签名
- RN 应用重打包
---

## 一句话结论

未加固的 React Native Android 应用把业务 JS 编译在未加密的 `assets/index.android.bundle` 里；抓包看到成对的签名头（如 `pmp-signature` + `pmp-timestamp`）后，美化 bundle 按头部名搜索定位签名函数，读出 `signature = HMAC-SHA256(signKey, s + timestamp)`（`s = JSON.stringify(body)` 或空串），再通过修改 bundle 把中间变量 `s` 加进请求头回显，重打包签名安装后抓包即得 `s`，最终可对任意请求重算签名。

## 原理

- **逻辑不在 dex**：React Native 用 JavaScript 写业务，编译产物是 `assets/index.android.bundle`。jadx 搜不到签名关键字是因为签名逻辑在 JS 层；`lib/arm64-v8a` 下出现 `libreactnativejni.so`、`libhermes*.so` 等即可判定 RN 应用，进而去 assets 找 bundle。
- **bundle 明文可读**：若未加密、未转 Hermes 字节码，bundle 就是可读 JS（可能被压缩成一行）。复制出来用 IDE 格式化后，按签名头的字面量（如 `Pmp-Signature`）搜索即可定位构造请求头的函数。
- **签名表达式**：原文定位到 `s = t ? JSON.stringify(t) : ''`、`c = Date.now()`、`l = x(s, c)`，请求头 `Pmp-Signature: l`、`Pmp-Timestamp: c`；函数 `x(t, n)` 为 `o = t + n; return H(o, env.signKey).toString()`，即对 `s + timestamp` 用固定 key 做带密钥哈希，输出 64 位十六进制，指向 HMAC-SHA256。`signKey` 就写在 bundle 的 `env` 配置里（`signKey: '...'`）。
- **补丁回显中间值**：请求体对应的 JSON 变量 `t` 在代码里不易追溯，可直接在 bundle 的 headers 对象中加一项 `'s': s`（或加 `console.log`），让 `s` 随请求发出。修改后的 bundle 通过 `adb push` 放回设备，替换进 APK 后重打包、重签名、安装，抓包即可看到 `s` 的真实值（本题请求体为 `{}`，故 `s = "{}"`）。
- **验证**：对 `s + timestamp` 用同一 `signKey` 做 HMAC-SHA256，输出与抓到的签名头逐字节一致（可用 CyberChef 的 HMAC 配方或命令行），签名算法即还原完成，之后可离线伪造任意请求的签名。
- **边界**：新版 RN 常把 bundle 编译为 Hermes 字节码（文件头非明文 JS），需要先用 hermes-dec 等工具反汇编；bundle 加密或签名逻辑下沉到原生 so/白盒实现时，本路径不适用。

## 触发条件

- APK 未加固、bundle 未加密（检查 assets/index.android.bundle 是否为可读 JS/JSON 文本）。
- 流量中存在随请求变化的签名字段与时间戳字段。
- 应用可被修改后重打包并安装（无签名校验/完整性保护，或可绕过）。
- 签名算法为常见哈希/HMAC 且 key 硬编码在 JS 中。

## 利用步骤

1. 抓包确认签名字段（如 `pmp-signature` 64 位 hex 与 `pmp-timestamp` 毫秒时间戳成对出现），记录一组请求的 body、timestamp、signature。
2. 用开发者助手/查壳工具确认未加固；jadx 搜索签名关键字无果时，检查 `lib/` 是否含 `libreactnativejni.so` 等 RN 特征库。
3. 解包 APK 取 `assets/index.android.bundle`，在 IDE 中格式化，搜索签名头字面量定位签名函数与 `env.signKey`。
4. 修改 bundle 在请求头中加入中间变量（如 `'s': s`），保存后用 `adb push` 放到设备，替换进 APK 重打包、重签名并安装。
5. 运行修改版 App 触发同一请求，抓包读取回显的 `s`，确认其生成方式（如 `JSON.stringify(body)`）。
6. 本地用 HMAC-SHA256(signKey, s + timestamp) 计算并与原签名比对；一致后即可批量重算签名，配合重放/改包测试。

## PoC

```bash
# 签名输入为 s 与 timestamp 的字符串拼接，key 为 bundle 中的 signKey
printf '%s' '<s><timestamp>' | openssl dgst -sha256 -hmac '<signKey>'
# 输出应与抓包中的 signature 头一致（64 位十六进制）
```

bundle 补丁示例（在 headers 对象中增加回显字段）：

```js
headers: {
  'Content-Type': 'application/json',
  'Pmp-Signature': l,
  'Pmp-Timestamp': c,
  's': s            // 临时调试字段，观察签名输入
}
```

## 变体与关联

- Flutter 应用签名逆向走另一条路（libapp.so/Dart 快照与 MD5 Sink hook），参见 `mobile-android-flutter-sign-blutter-md5-sink-hook`；同为跨平台框架，JS/Dart 层逻辑都不在 dex 中。
- 其他 Hybrid 框架（Cordova/Ionic/uni-app）同样把业务代码放在 assets 的 JS/HTML 包里，可复用“解包 assets → 搜签名头 → 补丁回显 → 复现算法”的流程。
- 若 bundle 为 Hermes 字节码，需先反汇编（hermes-dec/锤子等）再搜索字符串；若签名在原生层，则转 so 逆向与 Frida hook。
- 固定 key + 时间戳的签名方案可被离线重算，结合时间戳窗口可重放/伪造请求，参见库内各类请求签名伪造卡。

## 检测与防御

- 开发侧：不要把签名 key 放在 JS bundle 中；启用 Hermes 字节码并加密/混淆 bundle；关键签名下沉到原生并做完整性校验（防重打包）；服务端对时间戳做短窗口校验并加 nonce/一次性随机数，降低重放与伪造价值。
- 测试侧：发现成对的时间戳+签名头即可按本流程尝试还原；重打包失败时优先检查签名校验与 bundle 加密。
- 检测侧：重打包应用的签名证书与原版不同，可结合证书指纹与完整性校验识别改包客户端。
