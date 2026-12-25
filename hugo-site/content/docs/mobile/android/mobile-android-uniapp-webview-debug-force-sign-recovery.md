---
id: mobile-android-uniapp-webview-debug-force-sign-recovery
title: uni-app 应用签名逆向：Frida 强制开启 WebView 调试，从 app-service.js 还原 secret=md5(路径+uid+期数+时间戳+uid) 并复算伪造请求
type: scenario
domain: mobile
path: mobile/android
technique: uniapp-webview-debug-force-sign-recovery
tags:
- android
- uniapp
- webview
- frida
- chrome-inspect
- app-service-js
- signature
- md5
- request-forgery
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1070
  verified_at: '2026-12-11T18:04:55+08:00'
  notes: 已对照原文及11张图核对；dc/io与__UNI__结构、Frida三构造器hook+静态覆写、算法助手webViewDebug、chrome://inspect目标、Network仅本地图片、app-service.js中secret=md5(daily_sign/executeLog+uid+periods+timestamp+uid)、MD5复算与抓包一致均相符；与同框架OkHttp抓包卡为相邻环节related非同链，正常入库无需force；未含来源URL字段，未填受影响版本正确
url: /docs/mobile/android/mobile-android-uniapp-webview-debug-force-sign-recovery/
draft: false
kb_aliases:
- uniapp 强制开启 WebView 调试
- setWebContentsDebuggingEnabled Frida hook
- app-service.js 提取签名算法
- uniapp secret 复现
- uni-app 打卡签名伪造
---

## 一句话结论

对禁止 WebView 调试的 uni-app 打包 Android App，可用 Frida hook `android.webkit.WebView` 的三个构造器并在初始化后调用 `setWebContentsDebuggingEnabled(true)`（同时把该静态方法覆写为恒 true），再在 Chrome `chrome://inspect` 中调试 `__uniappview.html` 并静态搜索 `app-service.js`，即可从 JS 逻辑层还原请求签名算法；案例的 secret 就是 `md5("daily_sign/executeLog" + uid + 期数 + 时间戳 + uid)`，复算与抓包值一致后即可对任意参数生成合法签名、构造打卡请求。

## 原理

- **uni-app 特征**：APK 资源出现 `dc`、`io` 等非原生开发的包目录，以及 `assets/apps/__UNI__<ID>/www/`（含 `app-service.js`、`app-view.js`、`app-config.js`、`manifest.json`）；App 端页面基于 WebView 渲染，uiautomatorviewer 的布局树里能看到 `android.webkit.WebView` 节点。
- **逻辑层在 app-service.js**：uni-app 把业务逻辑（路由、请求封装、字段与签名生成）编译进 `app-service.js`；未加固/未混淆时可直接格式化后审阅，这是找签名算法的主战场。
- **调试被关闭的绕过**：应用通常调用 `WebView.setWebContentsDebuggingEnabled(false)` 或默认不开启调试。Frida 对 WebView 的三个 `$init` 重载做 hook，在原始构造执行完后调用 `this.setWebContentsDebuggingEnabled(true)`，并覆写静态方法本身恒置 true，从而让应用后续创建的 WebView 都处于可调试状态；spawn 模式启动保证在 WebView 创建前完成 hook。
- **DevTools 观察**：调试开启后 `chrome://inspect` 会列出类似 `WebView in uni.UNI...` 的目标（页面 `file:///data/user/0/<pkg>/files/apps/__UNI__.../www/__uniappview.html`），inspect 打开完整 DevTools；本案例 Network 里只有本地图片，说明请求由原生层发出、数据在 JS 层组织，因此转向 `app-service.js` 静态分析。
- **签名算法还原**：在 `app-service.js` 搜索签名参数名（案例为 `secret`），找到 `a = md5("daily_sign/executeLog".concat(uid).concat(periods).concat(timestamp).concat(uid))`，与请求体字段（`AppTimestamp`、`periods`、`timestamp`、`type`）一一对应；secret 为 32 位十六进制，先按 MD5 假设用工具对拼接串复算，与抓包值完全一致即确认。
- **可伪造性**：签名只由客户端已知字段拼接后做 md5，无服务端密钥/盐参与，任何拿到算法的人都能为任意 uid、任意期数和当前时间戳生成合法 secret，从而重放或构造业务请求。
- **替代工具**：不写 Frida 时也可用"算法助手"类工具的 `webViewDebug` 开关（使 webView 可调试）达到同样效果。

## 触发条件

- 目标为 Android uni-app 应用（资源含 `__UNI__*/www`、`dc`/`io` 特征），业务请求携带 JS 生成的签名/加密字段；
- 设备可运行 Frida（root 或可注入的 frida-server），应用未启用强反调试；
- 应用关闭了 WebView 调试，或需要动态观察 JS 行为；
- 签名算法不在 native .so / 服务端下发，且 `app-service.js` 可读（未加固混淆）。

## 利用步骤

1. 解包或 jadx 确认 uni-app 结构，定位 `assets/apps/__UNI__*/www/app-service.js`。
2. 编写 Frida hook（见 PoC），以 spawn 模式启动目标：`frida -U -f <package> -l hook.js --no-pause`。
3. Chrome 打开 `chrome://inspect`，在 Remote Target 中找到 WebView 目标，点击 inspect。
4. 触发一次业务请求（如打卡），在 DevTools Network 或抓包工具中记录请求体：签名值 secret 与参与字段（时间戳、期数等）。
5. 在 `app-service.js` 中搜索 secret/字段名，定位拼接与哈希逻辑。
6. 用 MD5 工具对按算法拼接的字符串复算，与抓包值比对确认；随后按业务字段生成任意签名，构造/重放请求。

## PoC

```javascript
// hook.js：强制开启 WebView 调试
Java.perform(function () {
  var WebView = Java.use('android.webkit.WebView');
  var sigs = [
    ['android.content.Context'],
    ['android.content.Context', 'android.util.AttributeSet'],
    ['android.content.Context', 'android.util.AttributeSet', 'int']
  ];
  sigs.forEach(function (sig) {
    WebView.$init.overload.apply(WebView.$init, sig).implementation = function () {
      var ret = this.$init.apply(this, arguments);
      this.setWebContentsDebuggingEnabled(true);
      return ret;
    };
  });
  WebView.setWebContentsDebuggingEnabled.implementation = function () {
    this.setWebContentsDebuggingEnabled(true);
  };
});
// frida -U -f <package_name> -l hook.js --no-pause
```

```javascript
// app-service.js 中还原出的签名（案例）
var secret = md5("daily_sign/executeLog" + uid + current_periods + timestamp + uid);
```

```http
POST /api/user/daily_sign/executeLog HTTP/1.1
Host: <api-host>
Content-Type: application/json

{"AppTimestamp": <ts>, "secret": "<复算的 md5>", "periods": <期数>, "date": "<日期>", "type": 1}
```

## 变体与关联

- 关联：[[mobile-android-uniapp-traffic-capture-okhttp-hook-encryption-locate]]（同框架的 OkHttp hook 抓包与 JS 定位加密）、[[mobile-miniprogram-devtools-force-enable-wechat-version-pin]]（同类"强制开启调试"手法，小程序场景）。
- 变体：签名换成 HMAC/RSA/AES 时，先在 DevTools 断点或 hook 哈希/加密函数取输入输出；应用加固/JS 混淆时需先脱壳、格式化或动态 dump 逻辑层；页面为 nvue 时 WebView 调试点不同。
- 边界：算法由 native .so 实现或密钥服务端下发时，本静态路线不成立，需动态 hook 或协议逆向。

## 检测与防御

- 应用侧：`setWebContentsDebuggingEnabled(false)` 不能作为安全边界；签名算法与密钥不应完全落在客户端可读 JS 中，应加入服务端密钥/盐或放到 native 并加固；
- 服务端：对打卡/任务类接口做业务风控（频次、时间戳与服务器时间偏差、设备指纹、参数合理性），签名只作为完整性校验而非唯一防线；
- 检测调试/hook：监控 Frida 特征（默认端口、进程名、库注入）与 `chrome://inspect` 附带的调试连接；
- 监控同一账号或设备短时间高并发、期数/时间戳完全可控的异常请求。
