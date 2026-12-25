---
id: tools-frida-spawn-injection-timing-oncreate-sslcontext-init-hook
title: Frida hook 时机：目标在 Activity.onCreate 里初始化 SSLContext（SSL pinning），启动后 attach 已错过 init 调用 → 用 spawn 模式在启动前注入脚本
type: scenario
domain: tools
path: tools/frida
technique: frida-spawn-timing-early-hook-oncreate-sslcontext
tags:
- frida
- android
- spawn
- hook-timing
- ssl-pinning
- sslcontext
- onCreate
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1459
  verified_at: '2026-12-21T06:16:17+08:00'
  notes: '已对照原文核对：onCreate 里 prepareSslPinning 调 SSLContext.init 导致启动后 attach 错过时机、旧版 frida 10.6.55 的 -f 配 -l 不自动加载脚本、Python device.spawn→attach→create_script→resume→script.load 顺序、成功后需前后台切换一次（frida-java issue #29）均与原文一致；应用包名与类名已匿名化，domain=tools 与 path 首段一致。判断保留：属 hook 时机/早注入方法（可迁移），与既有 tools/frida 卡同族，非纯参数教程。未验证点：『新版 -f -l 可直接用』系对旧版本缺陷的推断，原文未明说。'
url: /docs/tools/frida/tools-frida-spawn-injection-timing-oncreate-sslcontext-init-hook/
draft: false
kb_aliases:
- Frida spawn 注入时机
- onCreate hook 时机
- SSLContext.init 错过 hook
- frida device.spawn 脚本加载
- frida -f -l 不加载脚本
- early instrumentation frida
---

## 一句话结论

当目标的 SSL pinning 在 `Activity.onCreate` 里完成（如 `prepareSslPinning()` → `SSLContext.getInstance("TLS")` → `sslContext.init(...)`），而你是 APP 启动后才 attach 上去的，hook `SSLContext.init` 的脚本会错过这次 init 调用（hook 装上了但没被触发）。解决办法是用 spawn 模式让 Frida 先把进程拉起来停在启动前并完成脚本注入再放行：新版 `frida -U -f <pkg> -l script.js --no-pause`；原文的老版本（10.6.55）中 `-f` 配 `-l` 不自动加载脚本，需改用 Python API 手动控制：`device.spawn([pkg])` → `device.attach(pid)` → `session.create_script(jscode)` → `device.resume(pkg)` → `script.load()`。

## 原理

- 两种注入模式：attach（进程已在跑，如 `frida -U -p <pid>` / `frida -U <name>`）与 spawn（Frida 以调试方式创建进程并停在入口，注入 agent/脚本后再 resume）。
- 目标把 SSLContext.init（或其它一次性初始化，如 pinning 的 keystore/TrustManagerFactory 构造）放在 `Activity.onCreate`：attach 模式下 APP 已经启动完成，init 早已执行过 → hook 不到；即使之后 TLS 连接再建立，SSLContext.init 也不会再被调用。
- spawn 模式在 APP 代码执行前挂好 hook，init 被调用时脚本已在位，即可改写 `SSLContext.init` 参数（传入自建 TrustManager）。
- 原文的坑与现象：
  - frida 10.6.55 里 `frida -U -f <pkg> --no-pause -l script.js` 的 `-l` 没生效（spawn 后没有自动 load 脚本），于是改用 Python API 控制注入顺序。
  - 注入成功后需前后台切换一次才 hook 到 init（作者猜测与 frida-java 注入 onCreate 的问题有关，见 frida-java issue #29）。
- 边界：spawn 只解决“注入早于 init”；目标若有 Frida/反调试检测，还需额外绕过（见关联卡）。

## 触发条件

- 目标在 Activity.onCreate（或 Application 创建早期）一次性初始化 SSLContext / SSL pinning / 其它只在启动时执行的逻辑。
- 你只能用 Frida（有 root 用 frida-server，或免 root 用 gadget），且启动后 attach 太晚导致 hook 不触发。

## 利用步骤

1. 确认初始化时机：看源码/反编译（如 `prepareSslPinning` 在 onCreate 里调用）或 hook onCreate 打印确认。
2. 用 spawn 模式启动：`frida -U -f <包名> --no-pause -l script.js`。
3. 若脚本没有自动加载（老版本），改用 Python API 按顺序手动控制：
   ```python
   device  = frida.get_usb_device(timeout=5)
   pid     = device.spawn([APP_NAME])
   session = device.attach(pid)
   script  = session.create_script(jscode)
   device.resume(APP_NAME)
   script.on('message', on_message)
   script.load()
   ```
4. 脚本在 `Java.perform` 里用 `Java.registerClass` 实现 `X509TrustManager`（返回空实现）得到 trust-all TrustManager，再覆写 `SSLContext.init` 换入 `TrustManagers = [TrustManager.$new()]`。
5. 成功日志：`Custom, Empty TrustManager ready` → `Overriding SSLContext.init() with the custom TrustManager`。
6. 若仍未触发，把 APP 切后台再回前台（重走 onCreate）再试。

## PoC

Frida 脚本（原文）：

```javascript
'use strict';
setImmediate(function() {
  send("hooking started");
  Java.perform(function() {
    var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    var TrustManager = Java.registerClass({
      name: 'com.example.test.TrustManager',
      implements: [X509TrustManager],
      methods: {
        checkClientTrusted: function (chain, authType) {},
        checkServerTrusted: function (chain, authType) {},
        getAcceptedIssuers: function () { return []; }
      }
    });
    var TrustManagers = [TrustManager.$new()];
    send("Custom, Empty TrustManager ready");
    SSLContext.init.implementation = function (keyManager, trustManager, secureRandom) {
      send("Overriding SSLContext.init() with the custom TrustManager");
      this.init.call(this, keyManager, TrustManagers, secureRandom);
    };
  });
});
```

overload 写法（原文另一处）：

```javascript
var SSLContext_init = SSLContext.init.overload(
    '[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom');
SSLContext_init.implementation = function (keyManager, trustManager, secureRandom) {
    SSLContext_init.call(this, null, TrustManagers, null);
};
```

Python spawn 注入脚本（原文精简）：

```python
import codecs
import frida

APP_NAME = "com.example.target"
jscode = codecs.open("hooks.js", "r", encoding="utf8").read()
device = frida.get_usb_device(timeout=5)
pid = device.spawn([APP_NAME])
session = device.attach(pid)
script = session.create_script(jscode)
device.resume(APP_NAME)
script.on("message", lambda m, d: print(m))
script.load()
input()
```

## 变体与关联

- [[mobile-android-frida-ptrace-slot-antidebug-spawn-resume]]（spawn 模式绕过 ptrace 占坑反调试，同样是“抢在 APP 代码前注入”）
- [[tools-frida-application-attach-classloader-hardened-app-hook]]（Application.attach 只在启动早期执行一次，必须 spawn 在前注入）
- [[mobile-android-frida-sslcontext-repinning-custom-ca]]、[[mobile-android-ssl-pinning-bypass-cert-frida]]（SSLContext.init hook 的具体 pinning 绕过脚本）
- 变体：hook `Application.onCreate`/`attachBaseContext`/`ActivityThread` 等启动早期入口时同样有 attach 来不及的问题，一律用 spawn。

## 检测与防御

- 客户端：检测调试状态/被 spawn、Frida 特征；初始化流程做完整性校验。
- 防御侧：pinning 放启动早期一次性初始化能抗“事后 attach”，但仍挡不住 spawn 抢前；需叠加反调试/反 Frida 检测。
