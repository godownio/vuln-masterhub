---
id: web-generic-xss-global-function-declaration-hoist-navigator-ua-spoof
title: Chromium 内核浏览器全局函数声明提升覆盖原生只读 window.navigator：隐藏 iframe 取回未被覆盖的原生 Navigator，Proxy 拦截 get 返回伪造 userAgent
type: scenario
domain: web
path: web/generic/xss
technique: global-function-declaration-hoist-navigator-ua-spoof
tags:
- javascript
- client-side
- browser-object
- window-navigator
- function-hoisting
- user-agent-spoof
- proxy
- fingerprint
- xss
- web
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
affected_versions: Chrome 50+（原文称 Chrome 50 至当时最新版均存在，含各类 Chromium 内核浏览器）
verification:
  verified_by: verifier-V1535
  verified_at: '2026-12-22T14:45:40+08:00'
  notes: 已对照原文核对：机制、PoC 与原文一致，隐藏 iframe 取回原生 Navigator、Proxy 拦截 get 的细节与原文相符；原文 4 张外链图片未下载，未能逐图核对，卡片内容依据正文文字。
url: /docs/web/generic/xss/web-generic-xss-global-function-declaration-hoist-navigator-ua-spoof/
draft: false
kb_aliases:
- 全局函数声明提升覆盖 window.navigator
- function navigator(){} 覆盖 navigator
- 重写只读 navigator 对象
- 伪造 navigator.userAgent
- 隐藏 iframe 取回原生 Navigator
- Proxy 篡改 userAgent
- 页面内 UA 伪造
---

## 一句话结论

在受影响的 Chromium 内核浏览器（原文标注 Chrome 50 至当时最新版均存在）里，全局作用域的 `function navigator(){}` 会在函数声明提升阶段覆盖原本赋值无效的 `window.navigator`，使其变成普通可写属性；由于原对象已被覆盖，脚本新建一个隐藏 iframe、从 `window.frames[0].window.navigator` 取回未被污染的原生 Navigator 对象，再用 Proxy 拦截 `get`，就能让页面读到的 `navigator.userAgent` 变成攻击者指定的假值，其余属性照常透传。

## 原理

- 正常情况下 `window.navigator` 是只读属性（对它赋值无效），页面拿到的是浏览器真实的 UA 等指纹。
- 在受影响的 Chromium 内核版本中，全局 `function navigator(){}` 在声明提升阶段覆盖 `window.navigator`，使它变成普通可写属性，于是 `window.navigator = new Proxy(...)` 能生效。其它非 Chromium 内核浏览器按规范抛 TypeError（原文在 location 场景给出的报错为 `TypeError: can't redefine non-configurable property location`，同名原生属性不可重定义同理）。
- 备份原对象：`function navigator(){}` 必须先声明（会被提升），此时 `window.navigator` 已不可用；但每个 iframe 有自己独立的 window 全局对象，新建 iframe 的窗口里 `navigator` 未被污染。脚本动态创建一个宽高 0、`display: none` 的 iframe 追加到文档，从 `window.frames[0].window.navigator` 拿到原生 Navigator。
- 包装：`new Proxy(_navigator, { get: ..., set: ... })` 的 `get` trap 对 `userAgent` 返回假字符串，其它属性 `return target[prop]` 透传；`set` trap 用 `Reflect.set` 保持写行为。
- 效果：页面通过 `window.navigator.userAgent` 做的 UA 识别、前端风控/统计拿到的都是假 UA；按原文的说法是「让网站得到的浏览器信息（如 userAgent）失真」。

## 触发条件

- 攻击者可控 JS 在页面上下文里以全局作用域经典脚本执行（XSS、恶意/被篡改的第三方脚本、恶意扩展注入脚本等）；
- 浏览器为受影响的 Chromium 内核版本（原文：Chrome 50 至当时最新版，各类 Chromium 内核浏览器同样受影响）；
- 页面后续会读取 `navigator.userAgent`（或其它 navigator 属性）并据此做判断：前端 UA 识别、仅按 UA 的访问限制、统计/指纹等。

## 利用步骤

1. 确认注入脚本以全局作用域经典脚本执行，且页面之后会读取 `navigator.userAgent` 等属性。
2. 声明 `function navigator(){}`，利用函数声明提升覆盖 `window.navigator`。
3. 动态创建隐藏 iframe（宽高 0、`display: none`）并追加到 `document.lastChild`。
4. 从 `window.frames[0].window.navigator` 取回原生 Navigator 对象。
5. `window.navigator = new Proxy(_navigator, { get: ... })`：`userAgent` 返回假值，其余属性透传。
6. 页面读取 `navigator.userAgent` 得到假 UA。

## PoC

注入到目标页面上下文、且先于页面读取 UA 的脚本执行（假 UA 串为占位）：

```html
<script>
  var _navigator;

  // 全局同名函数声明：函数声明提升后覆盖原生 window.navigator（仅受影响的 Chromium 内核版本）
  function navigator() {}

  // 用隐藏 iframe 的独立 window 取回未被覆盖的原生 Navigator
  var frame = document.createElement('iframe');
  frame.width = frame.height = 0;
  frame.style.display = 'none';
  document.lastChild.appendChild(frame);

  _navigator = window.frames[0].window.navigator;

  // 包装：userAgent 返回假值，其余属性透传
  window.navigator = new Proxy(_navigator, {
    set: function (target, prop, value, receiver) {
      return Reflect.set(target, prop, value, receiver);
    },
    get: function (target, prop, receiver) {
      if (prop === 'userAgent') {
        return 'this is a faked userAgent';
      }
      return target[prop];
    }
  });
</script>
```

## 变体与关联

- 同源手法的 location 版本（劫持 location.href 跳转）：[[web-generic-xss-global-function-declaration-hoist-location-hijack]]
- 同页攻击者脚本 hook 内置对象截获敏感数据：[[web-generic-inpage-script-builtin-hook-js-secret-interception]]
- 变体：`get` trap 里同样可拦截 `platform`、`language`、`languages`、`vendor`、`webdriver` 等指纹属性（原文只演示了 `userAgent`，其它属性按同法处理，属同法扩展）。

## 检测与防御

- 检测：在页面最前面的脚本里保存原生 navigator 引用并比对（`window.navigator !== window.__nativeNavigator`、`typeof window.navigator === 'function'`）；服务端对 UA 与其它信号（真实请求头、TLS 指纹、行为特征）做交叉校验；监控异常 iframe 注入与脚本变更。
- 防御：不要用客户端 `navigator.userAgent` 做安全判定或唯一依据；CSP/SRI 与第三方脚本审计降低脚本注入面；页面最前保存原生引用做完整性校验；这是 Chromium 的实现缺陷，最终依赖浏览器厂商修复。
