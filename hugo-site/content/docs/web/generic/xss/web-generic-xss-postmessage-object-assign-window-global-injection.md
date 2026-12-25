---
id: web-generic-xss-postmessage-object-assign-window-global-injection
title: postMessage 消息体经 Object.assign(window, e.data) 合并：攻击者给 window 定义任意全局变量，补全后续 eval 所需的标识符
type: scenario
domain: web
path: web/generic/xss
technique: postmessage-object-assign-window-global-injection
tags:
- xss
- dom-xss
- postmessage
- object-assign
- window
- global-variable-injection
- iframe
- data-uri
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1326
  verified_at: '2026-12-16T16:47:20+08:00'
  notes: 已对照原文与图01核对：message 监听器内 Object.assign(window, e.data) 注入全局属性、e.source == iframe.contentWindow 校验、字符串消息 TypeError 与对象消息生效、location 被强制覆盖均与原文一致；无 CVE/版本；未执行 PoC。
url: /docs/web/generic/xss/web-generic-xss-postmessage-object-assign-window-global-injection/
draft: false
kb_aliases:
- Object.assign(window, e.data) 注入
- postMessage 全局变量注入
- postMessage 定义 window 属性
- window 全局变量污染
- Object.assign window XSS
---

## 一句话结论

页面的 `message` 监听器把消息对象直接 `Object.assign(window, e.data)` 时，能向父页发消息的 iframe（含攻击者控制 `src` 的 `data:` iframe）就能在父页面上下文定义或覆盖任意 `window` 全局属性——原文借此定义 `text`、`html`、`base64` 三个全局变量，使随后 `eval(url)` 把 `data:text/html;alert(document.domain);...` 当 JS 解析时不会在 `text / html` 处先抛 `ReferenceError`，从而执行到 `alert(document.domain)`。

## 原理

- `window` 是全局对象。`Object.assign(window, e.data)` 遍历 `e.data` 的自有可枚举属性并赋值到 `window`，等价于攻击者执行了 `window.text = 1; window.html = 1; window.base64 = 1`（属性名由攻击者决定），这些赋值立即成为全局变量。
- 来源校验 `e.source == iframe.contentWindow` 只确认消息来自页面自己创建的那个 iframe 窗口对象，不校验 iframe 内容与 origin。iframe 的 `src` 若可由攻击者指定为 `data:` URL，攻击者就是 iframe 文档的作者，校验形同虚设；`data:` 文档 origin 为 `null`，`e.origin === 同源` 类校验同样挡不住。
- 处理器在 assign 前执行 `e.data.location = window.location`：攻击者对象里原有的 `location` 字段被强制改写为当前页 Location，避免 `Object.assign` 把 `window.location` 改成攻击者想要的地址；因此 `location` 是该对象里唯一不可控的属性。
- 消息体必须是对象：原文先发字符串 `"test"`，`Object.assign(window, "test")` 试图按索引设置 `window[0]` 抛 `TypeError: Failed to set an indexed property on 'Window'`；发 `{}` 才走通，再发普通对象即可任意定义属性。
- 危害形态：给后续代码补出它引用的全局标识符（原文用于让 eval 里的 `text / html`、`base64` 是已定义变量），也可以覆盖已有全局变量/函数/配置开关，改变页面逻辑；与 `eval` 等 sink 或敏感配置变量组合时升级为 XSS/逻辑篡改。

## 触发条件

- 页面注册 `message` 监听，把 `e.data`（对象）交给 `Object.assign(window, e.data)`，或等价的 `Object.assign(globalThis, ...)`、`for..in` 拷贝到 window；
- 来源校验可满足或缺失：`e.source == iframe.contentWindow` 且 iframe 的 `src` 可控（如 `data:` URL），或完全未校验 `e.source`/`e.origin`；
- 发送方能发出对象形态的 `e.data`（`postMessage` 结构化克隆后仍是普通对象）；
- 同页后续逻辑依赖这些全局变量（如 `eval` 对 URL 字符串求值），或存在可被覆盖的全局配置/函数。

## 利用步骤

1. 读 `message` 监听器：确认 `Object.assign(window, e.data)`；注意 assign 前的 `e.data.location = window.location` 之类的预处理（`location` 不可控）。
2. 让攻击者控制的 iframe 发消息：`data:text/html,<script>window.parent.postMessage({text:1, html:1, base64:1}, "*")</script>`（原文经 hash 注入 `data:` URL 作为 iframe 的 `src`）。
3. 受害者页加载后 iframe 内脚本调用 `window.parent.postMessage(...)`，消息到达父页 `executeCtx`，`e.source == iframe.contentWindow` 通过，`Object.assign(window, e.data)` 把 `text/html/base64` 赋到 `window`。
4. 后续 `eval(url)` 执行时 `text/html` 已是 `1/1`，不抛 ReferenceError，紧接着的 `;alert(document.domain)` 语句得以执行。

## PoC

```js
// 父页 message 处理器（原文 executeCtx 主体）
window.addEventListener("message", function executeCtx(e){
  if (e.source == iframe.contentWindow){
    e.data.location = window.location; // location 被强制改回当前页，不可控
    Object.assign(window, e.data);     // 攻击者对象属性 => window 全局属性
    eval(url);
  }
});

// 攻击者构造的 data: iframe 内脚本
window.parent.postMessage({text:1, html:1, base64:1}, "*");
// 结果：window.text === 1, window.html === 1, window.base64 === 1
```

```text
# 以字符串发消息会失败（说明必须发对象）
window.parent.postMessage("test", "*")
# => Uncaught TypeError: Failed to set an indexed property on 'Window'
```

## 变体与关联

- 变体：`Object.assign(window, e.data)` 可换成 jQuery `$.extend(window, e.data)`、`for (k in e.data) window[k] = e.data[k]`、`Object.assign(globalThis, ...)` 等；合并目标也可能是页面配置对象而非 window 本身。
- 变体：`e.source == iframe.contentWindow` 校验下，受控 `data:`/`blob:` iframe 或可被攻击者写入内容的同源子页都能充当发消息的一方。
- 关联：[[web-generic-xss-eval-url-data-uri-js-syntax-polyglot]]（原文完整链：本手法定义的全局标识符让 eval(url) 的 URL/JS 多义性载荷通过求值并弹窗）；[[web-generic-xss-data-iframe-postmessage-innerhtml]]（postMessage 数据进 `innerHTML` sink 的变体）。
- 边界：handler 校验 `e.origin` 且 iframe 内容不受控时无法发送；`location` 等不可控属性被 handler 预先覆盖或赋值会导航；同页没有消费这些全局变量的后续逻辑时只是「属性注入」，需与后续 sink 组合才有 XSS 影响。

## 检测与防御

- 检测：搜 `addEventListener("message"` 处理器中的 `Object.assign(window`、`Object.assign(globalThis`、`e.data` 拷贝到 window/globalThis；检查来源校验是否只比 `e.source` 而 iframe `src` 可控。
- 防御：`message` 处理器校验 `e.origin` 白名单（不信任 `*`/`null`）并确认 `e.source` 是预期的、内容可信的窗口；不要把消息体合并进 `window`/`globalThis`，只读取白名单字段并校验类型；iframe `src` 限制为同源固定路径，必要时加 `sandbox` 禁用脚本。
