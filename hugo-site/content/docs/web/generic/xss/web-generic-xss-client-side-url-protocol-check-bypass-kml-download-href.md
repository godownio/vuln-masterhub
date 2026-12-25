---
id: web-generic-xss-client-side-url-protocol-check-bypass-kml-download-href
title: '仅前端 URL 协议校验可绕过：图层 Source URL 存 javascript: URI，下载链接 href 点击触发存储型 DOM XSS'
type: scenario
domain: web
path: web/generic/xss
technique: client-side-only-scheme-validation-stored-javascript-uri-href-xss
tags:
- xss
- dom-xss
- stored-xss
- javascript-scheme
- client-side-validation
- href
- kml
- self-xss
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1278
  verified_at: '2026-12-14T23:25:55+08:00'
  notes: '已对照原文与16张图核对：前端正则 ^\s*(http://|https://|docs://|$) 仅客户端校验、改包写 layers[].source.kml.url 为 javascript: URI、Download KML href 触发、公开发布扩散与 about:invalid 修复描述均与原文一致；在线服务无版本，未设置 affected_versions。'
url: /docs/web/generic/xss/web-generic-xss-client-side-url-protocol-check-bypass-kml-download-href/
draft: false
kb_aliases:
- '前端校验绕过存 javascript: URI'
- 图层 Source URL XSS
- 下载链接 href XSS
- 地图图层 javascript 伪协议
- Self-XSS 经公开发布扩散
---

## 一句话结论

地图服务的图层编辑弹窗只用前端正则校验 Source URL 是否以 `http(s)://`/`docs://` 开头，保存接口在后端不校验；用代理把已通过校验的请求改成 `javascript:alert(document.domain)` 持久化后，页面把该值渲染成“下载 KML”链接的 `href`，点击即在站点源内执行 JS。把地图公开发布后，任何访问者展开图层面板并点击下载链接都会触发，原本的 Self-XSS 变成存储型。

## 原理

- **校验只在对话框前端执行**：创建图层时对 Source URL 做 JavaScript 正则检查，要求匹配 `^\s*(http://|https://|docs://|$)`，不满足就提示 “Invalid URL - please include a protocol”。该校验在保存请求发出前、纯客户端完成。
- **改包即绕过**：先用合法的 `https://example.com` 通过校验并点保存，代理拦截 `POST /.api/maps/<id>`，把 `layers[].source.kml.url` 替换成 `javascript:alert(document.domain)` 后放行；后端只存储 JSON，不重新校验协议。
- **存储值直接进 href**：页面渲染 KML 图层时，把保存的 URL 原样用作“Download KML”链接的 `href`。点击该链接时，浏览器将 `javascript:` URI 当作脚本在页面源（地图站点域）内执行，构成 DOM 型 XSS。
- **修复方向印证了成因**：官方修复是在把 URL 用于 DOM 之前再校验，无效值替换为 `about:invalid#zClosurez`，而不是在保存时拦截；说明漏洞根源是“校验只做在输入侧前端，使用侧没有协议白名单”。
- **Self-XSS 扩散**：创建者的仪表盘还列出其他账号已发布地图、地图可发布到 `/crisismap/<域>/<名称>` 公开访问。攻击者把含恶意图层的地图发布后，任何访问者打开页面、展开 Layers、点击 Download KML 都会执行 payload，因此不再是只影响自己的 Self-XSS。
- **为什么成立**：`javascript:` 是合法 URL scheme；客户端校验从来不是安全边界，代理/直接调用 API 均可绕过；浏览器对 `href="javascript:..."` 的点击执行脚本。

## 触发条件

- 存在“URL 字段保存后原样用作链接 href/src”的功能（图层、附件、外链、下载来源等）。
- 协议校验只在浏览器端（正则/选择器/按钮禁用）执行，服务端保存接口无 scheme 白名单。
- 被污染的数据展示页可被他人访问（公开发布、分享链接），或受害者被诱导访问。
- 受害者点击该链接（结合点击劫持可免去自行寻找链接，见关联卡）。

## 利用步骤

1. 正常创建一个图层，Source URL 填 `https://example.com`，通过前端校验。
2. 开启代理拦截，点击保存，将 `POST /.api/maps/<id>` 中 `layers[].source.kml.url` 改为 `javascript:alert(document.domain)` 后发送（或直接调用保存 API）。
3. 重新加载页面，打开 Layers 面板，点击“Download KML”，确认在站点域弹出 `document.domain`。
4. 发布地图取得公开 URL，受害者打开后展开 Layers 并点击下载链接即触发；payload 可替换为读取 cookie/页面数据并外带。
5. 若希望受害者无需自行点击链接，可配合点击劫持把 iframe 内两步点击压到同一坐标（见关联卡）。

## PoC

保存请求（借合法值通过前端校验后改包）：

```
POST https://target.example/.api/maps/1234
Content-Type: application/json

{"id":"1234","title":"Untitled map","base_map_type":"ROADMAP",
 "layers":[{"id":"1","title":"Test layer","visibility":"DEFAULT_ON","type":"KML",
            "source":{"kml":{"url":"javascript:alert(document.domain)"}}}]}
```

渲染结果：

```html
<a href="javascript:alert(document.domain)">Download KML</a>
```

点击后脚本在站点源内执行（原文案例弹窗内容为 `google.org`）。

## 变体与关联

- 变体：`data:text/html,<script>…</script>`、`javascript://comment%0aalert(1)` 等伪协议；值先进入前端框架再由其写入 `href`/`src`。
- 与 [[web-generic-xss-filter-var-validate-url-javascript-scheme]] 的区别：那张卡是服务端 `FILTER_VALIDATE_URL` 放行伪协议；本卡是服务端完全没有协议校验，只靠前端正则，改包即过。
- 关联：[[web-generic-clickjacking-scaled-iframe-same-cursor-multi-step]]（用点击劫持强迫受害者点击该下载链接，把两步交互压缩为原地连点）。
- 审计点：搜索把数据库/配置值拼进 `href`/`src` 的位置，核对其协议白名单是否只在保存端前端执行。

## 检测与防御

- 服务端保存与输出两侧都对 URL 做 scheme 白名单（仅 http/https 等必要协议），拒绝 `javascript:`、`data:`、`vbscript:` 及控制字符。
- 渲染链接前再次校验，非法值统一替换为 `about:invalid`（原文修复方式）；不要依赖前端正则或按钮禁用。
- 检测：保存请求体中出现 `"url":"javascript:`/`data:text/html`；数据库中 URL 字段以 `javascript:` 开头；页面出现 `href="javascript:`。
- 加固：CSP 限制内联脚本执行；对可发布内容做服务端内容审核/转义。
