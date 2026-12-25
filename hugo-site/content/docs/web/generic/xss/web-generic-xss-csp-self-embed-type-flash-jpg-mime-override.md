---
id: web-generic-xss-csp-self-embed-type-flash-jpg-mime-override
title: CSP script-src 'self' 下用 <embed type="application/x-shockwave-flash"> 把仅允许 .jpg 上传的 SWF 载荷按 Flash 加载：Firefox 无视服务器 MIME 以 type 属性为准，同源执行 ActionScript 绕过 CSP
type: scenario
domain: web
path: web/generic/xss
technique: csp-self-embed-type-flash-jpg-mime-override
tags:
- xss
- csp
- csp-bypass
- flash
- swf
- embed
- mime-type
- file-upload
- firefox
- actionscript
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1537
  verified_at: '2026-12-22T15:39:24+08:00'
  notes: 已对照原文 3.2.2 节核对：仅允许 .jpg 上传时用 <embed type=application/x-shockwave-flash> 把编译后的 AS3 载荷(.jpg) 按 Flash 加载，Firefox 无视服务器返回 MIME 以 type 属性为准，高版本仅 Firefox 接受，PoC 与原文一致；ExternalInterface 调用为 AS3 侧通用写法且卡内已注明原文未给 AS 源码。测试浏览器版本（Chrome 54/Firefox 50）属测试环境而非受影响版本声明，未设 affected_versions。dedup 候选均为 related，无同链卡。
url: /docs/web/generic/xss/web-generic-xss-csp-self-embed-type-flash-jpg-mime-override/
draft: false
kb_aliases:
- embed type 属性覆盖 MIME
- application/x-shockwave-flash embed
- .jpg 当 SWF 加载
- flash 上传绕过 jpg 白名单
- Firefox 忽略服务器 MIME 用 type 属性加载
- embed 加载 flash 绕过 CSP
- jpg 后缀 flash 载荷
---

## 一句话结论

CSP 为 `script-src 'self'`（禁内联脚本）时，若上传点只允许 `.jpg` 等图片后缀，攻击者可把编译好的 ActionScript 3（SWF）改名成 `.jpg` 上传，再在注入点插入 `<embed src="http://target/upload/1.jpg" type="application/x-shockwave-flash"></embed>`：`<embed>` 的 `type` 属性让浏览器按 Flash 加载该资源，Firefox 无视服务器返回的 MIME（image/jpeg）而以标签的 type 为准，同源加载并执行其中的 AS 代码，绕过 script-src 'self' 对脚本来源的限制。

## 原理

- **为什么 `<script>` 走不通**：CSP `script-src 'self'` 禁止内联脚本；用 `<script src>` 引用同源 `.jpg` 时，浏览器按响应 MIME（image/jpeg）判定不可执行（原文 Chrome 中无法直接引用），且一般注入点也不允许直接写 `<script>` 标签。
- **`<embed>` 的 type 属性可以自己指定 MIME**：HTML5 `<embed>` 标签带 `type` 属性，用来告诉浏览器嵌入资源的 MIME 类型；浏览器据此选择插件（Flash）加载资源，而不是依赖服务器响应头里的 Content-Type。原文作者查遍 MIME 列表后选用了 Flash 的 `application/x-shockwave-flash`。
- **Firefox 的行为**：原文测试（Firefox 50）中，Firefox 无视服务器返回的 MIME，直接以标签内指定的 `type` 加载——把 `.jpg` 当 `application/x-shockwave-flash` 加载。原文称高版本中只有 Firefox 接受这种写法，Chrome 不接受。
- **上传载荷**：该 `.jpg` 实际是编译过的 ActionScript 3 脚本（SWF 文件改后缀）。Flash 加载后执行其中 AS 代码；SWF 与页面同源时可用 `ExternalInterface.call` 调用页面 JS（Flash 默认 allowScriptAccess=sameDomain 允许同源调用），或用 `navigateToURL` 打开 `javascript:` URL，从而在站点源下执行 JS。原文只说明载荷是编译过的 AS3 脚本，未在正文给出 AS 源码。
- **为什么能绕过 CSP**：`script-src` 只约束脚本（script 元素与内联脚本）；`<embed>` 属于插件内容，由 `object-src`（未设置时回退 `default-src 'self'`）约束。上传文件同源，因此 `default-src 'self'` 放行；CSP 不检查插件内部的 AS 代码，Flash 内调用 JS 在原文环境中也不受 script-src 约束。
- **前置**：上传点只允许图片后缀（如 .jpg）且不对文件内容做真实图片校验/重编码；文件同源可访问；受害者浏览器为仍启用 Flash 插件的 Firefox（Flash 已于 2020 年停止支持）。

## 触发条件

- CSP 为 `script-src 'self'`（或更严），但未设置 `object-src 'none'` / `plugin-types`；
- 上传点只接受 `.jpg` 等图片扩展名，且不校验/重编码文件内容（后缀白名单但内容不限）；
- 上传文件与主站同源、可直接访问；
- 页面存在 HTML 注入点，可写入 `<embed>` 标签；
- 受害者使用仍加载 Flash 插件的 Firefox（原文 Firefox 50；原文称高版本仅 Firefox 接受）。

## 利用步骤

1. 确认上传点只允许 `.jpg` 等图片后缀，且上传后的 URL 同源可访问。
2. 编译一个 AS3 SWF，代码调用页面 JS（如 `ExternalInterface.call("alert", "xss")`），把文件改名为 `1.jpg` 上传。
3. 在受 CSP 保护的页面注入点写入 `<embed src="http://target/upload/1.jpg" type="application/x-shockwave-flash"></embed>`。
4. 用 Firefox 打开页面：浏览器忽略服务器返回的 image/jpeg，按 type 属性以 Flash 加载该 `.jpg`，AS 代码执行，页面同源弹出 alert。

## PoC

```html
<embed src="http://127.0.0.1/upload/1.jpg" type="application/x-shockwave-flash"></embed>
```

说明：`.jpg` 内容为编译后的 AS3（SWF）文件；原文未给出 AS3 源码，`ExternalInterface.call` 为 AS3 侧调用 JS 的常见写法（也可用 `navigateToURL` 的 `javascript:` URL）。

## 变体与关联

- 关联：[[web-generic-xss-flash-as2-as3-geturl-externalinterface-asfunction-payloads]]（Flash 调 JS 的 payload：getURL/navigateToURL javascript:、ExternalInterface.call）。
- 关联：[[web-generic-file-upload-swf-active-content-upload-stored-xss]]（直接上传 .swf 被站点播放器加载的存储型 XSS；本卡是只允许 .jpg 时用 embed type 覆盖 MIME 加载）。
- 关联：[[web-generic-xss-flash-swf-parameter-injection]]（SWF 参数注入 Flash XSS）。
- 关联：[[web-generic-xss-csp-self-uploaded-js-same-origin-script]]（CSP script-src 'self' 下上传 JS 走 script src 的另一条路）。
- 边界：Chrome 不接受该写法；Flash 已停止支持、现代浏览器默认禁用；CSP 设置 `object-src 'none'` 或 CSP2 `plugin-types` 可阻断；上传点校验真实图片内容/重编码则无法落地。

## 检测与防御

- 检测：上传文件后缀为图片但文件头为 SWF（`FWS`/`CWS`/`ZWS`）；页面出现 `<embed type="application/x-shockwave-flash">`/`<object type=...>` 指向用户上传文件；CSP 违规报告。
- 防御：上传时校验真实文件类型并重编码图片；上传目录独立域或强制 `Content-Disposition: attachment`；CSP 增加 `object-src 'none'`；移除 Flash 支持。
