---
id: mobile-android-flutter-ssl-unpin-rsa-aes-traffic-decrypt
title: Flutter App 抓包：hook libflutter.so session_verify_cert_chain 绕过证书校验 + blutter/IDA 恢复符号并 hook 自定义 PEM 函数 dump RSA 私钥解 AES 流量
type: scenario
domain: mobile
path: mobile/android
technique: flutter-ssl-unpin-rsa-aes-traffic-decrypt
tags:
- android
- flutter
- reverse
- frida
- ssl-pinning
- rsa
- aes
- traffic-decrypt
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1029
  verified_at: '2026-12-10T06:27:24+08:00'
  notes: 已对照原文全部14张图片核对：图04字符串ssl_client交叉引用到sub_6DBE38、图05 Frida spawn后retval=0x1、图06 data/encryptKey响应、图07 blutter(Dart 3.5.1)输出、图09 rsaDecrypt_5c9f54/_transformPem_5c0fd4反编译、图10-11 dump出PKCS#8私钥、图12 WT-JS_DEBUG 1024位PKCS1Padding解出AES key 3a39b5a034514745、图14 CyberChef AES-ECB解出明文JSON，均与卡片一致；偏移随版本变化卡内已注明；原文未写受影响版本，未设置affected_versions；PoC未在仓库环境执行。
url: /docs/mobile/android/mobile-android-flutter-ssl-unpin-rsa-aes-traffic-decrypt/
draft: false
kb_aliases:
- Flutter 证书校验绕过
- session_verify_cert_chain
- libflutter.so hook
- blutter addNames.py
- _transformPem dump 私钥
- data encryptKey 流量解密
- Flutter app 逆向抓包
---

## 一句话结论

Flutter App 的 HTTPS 抓包会因 libflutter.so 内置的证书校验而失败：用 Frida hook `session_verify_cert_chain`（在 libflutter.so 里通过字符串 `ssl_client` 定位）把返回值改为成功即可抓包；若接口用「RSA 包裹 AES 密钥」的信封格式（响应含 `data` 与 `encryptKey`），再用 blutter 恢复 libapp.so 的 Dart 符号、在 IDA 中定位 `rsaDecrypt` 及其调用的自定义 `_transformPem`，hook 该函数 dump 出内置 RSA 私钥，即可用私钥解 `encryptKey` 得到 AES key、以 ECB 模式解 `data` 拿到明文。

## 原理

- Flutter 的网络栈使用 BoringSSL 与自带的证书校验逻辑（不读系统用户证书），代理中间人的证书链校验失败时 Burp 显示 CONNECT 握手失败（客户端 SSL 握手失败）。
- libflutter.so 中执行证书链校验的函数为 `session_verify_cert_chain`：在 IDA 字符串窗口搜索 `ssl_client`（其附近还有 `Handshake error in client`、`SSL client` 等串），交叉引用即可定位该函数；不同 Flutter 引擎版本偏移不同，需按目标 so 现找。Frida `Interceptor.attach(base+offset)` 后在 `onLeave` 把返回值替换为非 0（`retval.replace(0x1)`）即视为校验通过。
- 由于 hook 要在 libflutter.so 加载后立即生效，spawn 模式下先 hook `android_dlopen_ext`，检测到加载 `libflutter.so` 再安装目标 hook。
- 常见加密信封：响应 JSON 为 `{"data":"<Base64 密文>","encryptKey":"<Base64>"}`。服务端用客户端公钥 RSA 加密随机 AES key 得到 `encryptKey`，再用该 AES key 加密业务数据得到 `data`；客户端用自己的 RSA 私钥解 `encryptKey` 得 AES key，再解 `data`。响应中没有 IV 字段通常意味着 AES 为 ECB 模式。
- Flutter 的 Dart 代码编译进 libapp.so，符号被剥离。blutter 可解析 Dart 快照/对象池并生成 IDA 脚本（`output/ida_script/addNames.py`），导入后函数名恢复为 `包名_类名_方法名_偏移` 形式（如 `ibox_flutter_cores_util_code_encrypt_utils_EncryptUtils::rsaDecrypt_5c9f54`），搜索 rsa/decrypt 即可定位解密函数。
- 该 `rsaDecrypt` 的反编译代码对应 Dart encrypt 库：`_transformPem(...)`（自定义，非库函数）→ `RSAKeyParser.parse`（把 PEM 解析成 RSAPrivateKey）→ `Encrypter(RSA(privateKey))` → `Encrypted.fromBase64` → `decrypt`。`_transformPem` 的返回值就是 RSA 私钥 PEM，hook 它的返回值即可 dump（原文为 PKCS#8 1024 位私钥），而无需还原该函数的内部逻辑。
- 拿到私钥后用 RSA 工具（原文 wt-js_debug，PKCS1 填充、输入为 Base64 的 `encryptKey`）解出 AES key，再用 CyberChef 以 AES-ECB 解 `data` 得到明文 JSON。

## 触发条件

- 目标为 Flutter 应用（APK 内含 `libapp.so` 与 `libflutter.so`），代理抓包时出现 TLS 握手失败。
- 有 root/可注入的测试设备与 Frida（spawn 模式），或可在模拟器上运行。
- 能静态分析 `libflutter.so`（IDA 字符串搜索）与 `libapp.so`（blutter + IDA）。
- 接口采用「RSA 包裹 AES key + AES 加密 data」信封，且客户端内置可导出的 RSA 私钥（自定义 PEM 转换函数是常见切入点）。

## 利用步骤

1. 解包 APK 确认 Flutter 特征（`lib/arm64-v8a/libapp.so`、`libflutter.so`）。
2. 代理抓包确认 CONNECT 握手失败，判断为客户端证书校验而非业务层问题。
3. IDA 打开 libflutter.so，字符串搜索 `ssl_client`，交叉引用定位 `session_verify_cert_chain`，记录偏移。
4. Frida spawn 运行 App，hook `android_dlopen_ext` 等待 libflutter.so 加载，再 attach 目标函数并在 `onLeave` 把返回值改为 0x1；重新抓包可见明文请求/响应。
5. 观察响应中的 `data`/`encryptKey` 字段，判断 RSA+AES 信封与 AES ECB。
6. blutter 处理 libapp.so，IDA 导入 `addNames.py` 恢复符号；搜索 rsa/decrypt 定位 `rsaDecrypt`，识别出自定义 `_transformPem`。
7. hook `_transformPem` 偏移，dump 返回值（hexdump 转 PEM）得到 RSA 私钥。
8. RSA 解密 `encryptKey` 得 AES key；AES-ECB 解密 `data` 得业务明文。

## PoC

```javascript
// 1) 绕过 libflutter.so 证书校验（偏移按目标版本用 ssl_client 字符串重新定位）
function hook_dlopen() {
  var android_dlopen_ext = Module.findExportByName(null, "android_dlopen_ext");
  Interceptor.attach(android_dlopen_ext, {
    onEnter: function (args) {
      var so_name = args[0].readCString();
      if (so_name.indexOf("libflutter.so") >= 0) this.call_hook = true;
    }, onLeave: function (retval) {
      if (this.call_hook) hook_flutter();
    }
  })
}
function hook_ssl_verify_result(address) {
  Interceptor.attach(address, {
    onEnter: function (args) { console.log("Disable SSL validation"); },
    onLeave: function (retval) { retval.replace(0x1); }
  })
}
function hook_flutter() {
  var addr = Module.findBaseAddress("libflutter.so");
  var funcAddr = addr.add(0x6DBE38);       // 示例偏移，必须按目标 libflutter.so 重新定位
  hook_ssl_verify_result(funcAddr);
}
hook_dlopen();
```

```javascript
// 2) dump 自定义 _transformPem 的返回值（RSA 私钥 PEM）
function hook_transformPem() {
  var baseAddr = Module.findBaseAddress("libapp.so");
  var addr = baseAddr.add(0x5c0fd4);       // 示例偏移，随版本变化
  Interceptor.attach(addr, {
    onEnter: function (args) { console.log("hook_transformPem"); },
    onLeave: function (retval) { console.log("retval: ", hexdump(retval, {length: 1000})); }
  })
}
```

说明：原文在 Pixel 2/Android 10 上完整打通（抓包成功、dump 出 PKCS#8 私钥、RSA 解出 AES key `3a39b5a034514745`、AES-ECB 解出明文 JSON）；PoC 未在本仓库环境执行，两个偏移均为原文示例，复现时必须按目标 so 重新定位。

## 变体与关联

- 证书校验绕过变体：除手工 hook 外可用 reFlutter 等工具重打包替换 libflutter.so 的校验逻辑；若 App 在 Java/native 业务层另做 pinning，还需配合 JustTrustMe/Frida 脚本逐层绕过。
- 符号恢复变体：blutter 失败时可用 IDA 的字符串/交叉引用 + Dart 对象池分析定位；Dart AOT 符号格式随引擎版本变化。
- 密钥获取变体：若私钥不在内存以 PEM 形式出现，可 hook RSA 解密函数返回值或 AES 解密入参（关联「hook CryptoHelper.getKey 固定随机 key」类卡片）；若 AES 为 CBC 需同时定位 IV。
- 关联卡片：[[mobile-android-aes-random-key-hook-fixed-iv-decrypt]]（hook 随机 AES key/固定 IV 的请求响应解密）；[[mobile-android-cherry-x-securityparams-encryptflag-hook-decrypt]]（加密参数入口 Hook）；[[mobile-android-sm2-sm4-sm3-native-key-patch-fixed-traffic-decrypt]]（patch so 固定国密密钥）。
- 边界：客户端内置私钥/可 hook 解密函数意味着协议机密性依赖客户端保护强度；服务端不校验签名时，解密后的明文还可进一步用于接口滥用测试。

## 检测与防御

- 防御：客户端不内置长期私钥，改用每会话/每设备密钥并由服务端校验签名与时间戳；Flutter 侧启用证书 pinning 与完整性校验（SafetyNet/Play Integrity），增加 hook/重打包检测；服务端对解密后的请求做业务鉴权与风控，不能把「客户端加密」当作安全边界。
- 检测（分析侧观察点）：Frida server 进程与 `android_dlopen_ext`/`session_verify_cert_chain` 的 hook；App 启动时的重打包/调试检测触发日志。
