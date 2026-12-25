---
id: web-generic-browser-extension-postmessage-origin-weak-validation-bypass
title: Chrome 扩展消息桥 origin 校验不严可绕：indexOf('.trusteddomain.com') 包含匹配被 https://a.trusteddomain.com.attacker.com 绕过，未锚定/点未转义正则被形似域绕过，任意网页可驱动扩展特权 API
type: scenario
domain: web
path: web/generic
technique: browser-extension-postmessage-origin-weak-validation-bypass
tags:
- browser-extension
- chrome
- postmessage
- origin-validation
- bypass
- content-script
- lookalike-domain
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1431
  verified_at: '2026-12-20T16:07:26+08:00'
  notes: 已对照原文核对：三种弱校验（indexOf('.trusteddomain.com') 包含、未锚定正则、点号未转义正则）及三条绕过串、静态 HTTPS origin 列表 includes、endsWith 标签边界、received_message.source===window 校验均与原文一致；未实测。
url: /docs/web/generic/web-generic-browser-extension-postmessage-origin-weak-validation-bypass/
draft: false
kb_aliases:
- 扩展 postMessage origin 绕过
- indexOf 包含匹配绕过 origin
- 未锚定正则绕过 origin
- 形似域名绕过 postMessage
- 扩展消息桥 来源校验
- 可信 origin 静态白名单
---

## 一句话结论

Chrome 扩展内容脚本常见「监听 `window.message` → 把网页消息转发给后台调用特权 Chrome API」的消息桥；当它校验 `received_message.origin` 时若写成 `origin.indexOf(".trusteddomain.com") !== -1`、`origin.match(/https?:\/\/www\.trusteddomain\.com/i)` 或 `origin.match(/https?:\/\/www.trusteddomain.com$/i)` 这类包含/未锚定/点号未转义的判断，攻击者用形似域名（`https://a.trusteddomain.com.attacker.com`、`https://wwwatrusteddomain.com`）即可通过校验，从任意网页驱动扩展特权 API；正确做法是可信 HTTPS origin 静态列表精确 `includes`，或按域名标签边界校验 `https://` + `endsWith("." + base_domain)` / `=== base`，并校验 `received_message.source === window`。

## 原理

- **消息桥模式**：内容脚本从网页 `window.addEventListener("message", ...)` 收消息，转发给后台页调用 Chrome 扩展 API；若来源校验缺失或可绕，任意网页都能驱动特权逻辑（文章把这类问题归为「不能信任网页发送的消息」）。
- **弱校验 1：indexOf 包含匹配**
  ```js
  if( received_message.origin.indexOf( ".trusteddomain.com" ) !== -1 ) { process_message(received_message); }
  ```
  `origin` 是字符串（`scheme://host[:port]`），不是解析后的对象。攻击者用自己的域名注册 `attacker.com` 下的 `a.trusteddomain.com.attacker.com`（origin 为 `https://a.trusteddomain.com.attacker.com`），字符串包含 `.trusteddomain.com`，校验通过。
- **弱校验 2：未锚定正则**
  `/https?:\/\/www\.trusteddomain\.com/i` 没有 `^`/`$`，`String.match` 只要在 origin 里找到子串就命中——同一个 `https://a.trusteddomain.com.attacker.com` 即可绕过。
- **弱校验 3：$ 锚定但点号未转义、无标签边界**
  `/https?:\/\/www.trusteddomain.com$/i` 里两个 `.` 是「任意字符」，`www` 与 `trusteddomain` 之间可以是任意字符：`https://wwwatrusteddomain.com`（`www` + `a` + `trusteddomain` + `.` + `com`）匹配成功。
- **根因**：`origin` 只是字符串，手写字符串/正则匹配与浏览器 URL 解析容易不一致；应由浏览器解析器或精确比较来做来源判断。
- **安全写法**：`var trusted_origins = ["https://trusteddomain.com", "https://www.trusteddomain.com", "https://extension.trusteddomain.com"];` 用 `trusted_origins.includes(received_message.origin)` 精确比较；要允许子域时按标签边界：
  ```js
  var message_origin = received_message.origin;
  var base_domain = "trusteddomain.com";
  if( message_origin.startsWith( "https://" ) &&
      ( message_origin.endsWith( "." + base_domain ) || message_origin === "https://" + base_domain ) ) { ... }
  ```
  并检查发送窗口：`if( received_message.source !== window ) { return; }`（文章亦提示 `chrome.tabs.get()` 的 Tab url 解析应交给 `new URL(input).origin === target_origin` 而不是自己正则）。

## 触发条件

- 扩展内容脚本以 `window.addEventListener("message")` 接收网页消息并转发后台/调用扩展特权 API（或据此做 DOM 操作/U层逻辑）；
- 对 `received_message.origin` 的校验用 indexOf/includes/startsWith（无标签边界）/未锚定正则/点号未转义等宽松匹配；
- 攻击者能控制或注册一个 origin 字符串能命中该宽松校验的域名（形似域、后缀域），或以 `window.open` 持有目标窗口引用/用 iframe 嵌入目标页；
- 内容脚本匹配的页面上 attacker origin 的消息能被投递（攻击者页 iframe 目标页后 `iframe.contentWindow.postMessage(payload, "*")`）。

## 利用步骤

1. 审计内容脚本：搜索 `addEventListener("message"` 与 `origin` 校验写法；记录 `process_message` 最终能调用的扩展特权能力。
2. 针对校验规则构造可命中的攻击者来源：
   - `origin.indexOf(".trusteddomain.com") !== -1` → `https://a.trusteddomain.com.attacker.com`；
   - `/https?:\/\/www\.trusteddomain\.com/i`（无锚点）→ 同上（字符串内出现子串即可）；
   - `/https?:\/\/www.trusteddomain.com$/i`（点未转义）→ `https://wwwatrusteddomain.com`。
3. 在攻击者来源的页面里嵌入目标站页面（或 `window.open` 打开），页面加载后 `targetWindow.postMessage(payload, "*")`。
4. 内容脚本的 message 监听收到消息，origin 校验被绕过 → 转发后台 → 特权 API 被以攻击者消息参数调用。

## PoC

```js
// 脆弱校验 1（文章原文）
window.addEventListener( "message", function( received_message ) {
    if( received_message.origin.indexOf( ".trusteddomain.com" ) !== -1 ) {
        process_message( received_message );
    }
}, false);
// 绕过: https://a.trusteddomain.com.attacker.com

// 脆弱校验 2
received_message.origin.match(/https?:\/\/www\.trusteddomain\.com/i)   // 绕过: https://a.trusteddomain.com.attacker.com
// 脆弱校验 3
received_message.origin.match(/https?:\/\/www.trusteddomain.com$/i)    // 绕过: https://wwwatrusteddomain.com
```

安全写法（文章原文）：

```js
var trusted_origins = [
    "https://trusteddomain.com",
    "https://www.trusteddomain.com",
    "https://extension.trusteddomain.com"
];
if( trusted_origins.includes( received_message.origin ) ) {
    process_message( received_message );
}

// 允许子域时：HTTPS + 标签边界
if( message_origin.startsWith( "https://" ) &&
    ( message_origin.endsWith( "." + base_domain ) || message_origin === "https://" + base_domain ) ) { ... }

// 校验发送窗口
if( received_message.source !== window ) { return; }
```

## 变体与关联

- 关联 [[web-generic-xss-postmessage-origin-regex-lookalike-domain-bypass]]：同为 origin 校验正则/包含匹配被形似域名绕过；那条 sink 是页面 `innerHTML`（DOM XSS），本卡是扩展消息桥 → 扩展特权 API，触发环境与后果不同。
- 关联 [[web-generic-browser-extension-postmessage-forged-message]]、[[web-generic-browser-extension-postmessage-bridge-xhr-sop-bypass]]：完全不校验来源的扩展消息桥（伪造消息/带 Cookie XHR 绕 SOP）；本卡是「有 origin 校验但可绕」。
- 关联 [[web-generic-url-backslash-authority-whitelist-bypass-postmessage-leak]]：URL 解析差异类绕过（对照）。
- 变体：`startsWith("http://trusted.com")` → `http://trusted.com.attacker.com`；`includes("trusted.com")` → `trusted.com.attacker.com`；无 `$` 正则 → 后缀追加；允许子域但未做 `https://` 检查 → http 子域被中间人；沙箱 iframe/data: 源为 `"null"`，若只校验 `origin === "null"` 可被利用。
- 边界：若用精确静态 origin 列表 compare、按标签边界判子域、并校验 `source === window`，或用 `new URL(...).origin` 精确对比，则不可绕过。

## 检测与防御

- 防御：`received_message.origin` 用静态 HTTPS origin 列表精确 `includes`；允许子域必须按域名标签边界（`endsWith("." + base)` 或 `new URL(origin).hostname` 判定），禁止 `indexOf`/`includes`/未锚定正则/点未转义正则；同时校验 `received_message.source === window`；消息内容做结构化白名单；对 `chrome.tabs` 拿到的 url 用 `new URL()` 解析 origin 再比较。
- 检测：SAST 搜内容脚本中 `addEventListener('message'` 及 `/origin\.(indexOf|match|includes|startsWith)/`；代码审计关注 `process_message` 通向的 Chrome 特权 API（tabs、cookies、storage、notifications、webRequest 等）。
- 分析侧：看到扩展 message 桥先找 origin 校验及其正则/匹配语义，构造能命中的攻击者域名（形似域/后缀域）验证。
