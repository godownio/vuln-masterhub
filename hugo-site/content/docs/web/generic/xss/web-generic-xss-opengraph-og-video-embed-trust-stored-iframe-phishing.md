---
id: web-generic-xss-opengraph-og-video-embed-trust-stored-iframe-phishing
title: Open Graph og:video 标签未验证：自建页面声明 og:type=video，LinkedIn 文章嵌入器按视频播放器加载攻击者页面（存储型 iframe 钓鱼）
type: scenario
domain: web
path: web/generic/xss
technique: opengraph-og-video-tag-trust-embed-stored-iframe
tags:
- xss
- oembed
- opengraph
- og-video
- stored
- iframe
- phishing
- embed
- schema-spoof
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1377
  verified_at: '2026-12-18T19:53:40+08:00'
  notes: '已对照原文与 15 张图核对：embed 请求 GET /pulse/api/edit/embed + X-Requested-With: XMLHttpRequest 与 embedIframe JSON 响应、三层嵌套 iframe、SnappySnippet 假登录页 showPassword() 采集 email/password、og:type=video/og:video/og:video:height=450 空页面、文章标题 Oops, something went wrong! 均与原文截图一致；已把 PoC 处图号由 12 修正为 13（12 为 Vimeo og:video 参考截图）。dedup 复查：仅与 oEmbed 代理改写卡 related（不同 sink），无重复。domain==path 首段（web）；原文无受影响版本，无 CVE；未执行 PoC。'
url: /docs/web/generic/xss/web-generic-xss-opengraph-og-video-embed-trust-stored-iframe-phishing/
draft: false
kb_aliases:
- Open Graph 未验证嵌入
- og:video 钓鱼
- LinkedIn 存储型 XSS
- Open Graph 嵌入注入
- og:video 嵌入注入
---

## 一句话结论

LinkedIn 文章编辑器的链接嵌入（unfurl）会抓取用户粘贴的 URL 并解析其 oEmbed / Open Graph 元数据：攻击者只需在自己的页面 `<head>` 声明 `og:type=video` 与 `og:video=<攻击者 URL>`，平台的嵌入器就把它当成"视频播放器"无边框地以 iframe 嵌进文章——`og:video` 指向的域名没有任何白名单校验，于是攻击者的高仿登录页被持久化渲染在 linkedin.com 的文章域名下，形成存储型 iframe 注入/钓鱼。

## 原理

- **嵌入链路**：在 LinkedIn 文章编辑器（linkedin.com/post/new）里粘贴链接时，编辑器请求 `GET https://www.linkedin.com/pulse/api/edit/embed?<URL 编码后的目标 URL>`（`X-Requested-With: XMLHttpRequest`），返回 `{"embedIframe":"<iframe src=\"https://www.linkedin.com/pulse/api/edit/embed?embed={...json...}&signature=...\"></iframe>","universal":true}`；`embed` JSON 里有 `request.originalUrl/finalUrl`、`provider`、`data`（`com.linkedin.treasury.Video.html` 形如 `<iframe ... src="//media.licdn.com/embeds/media.html?src=https://www.youtube.com/embed/<id>&url=...&type=text/html&schema=youtube">`）、标题/描述/缩略图等。编辑器把返回的 iframe 放进文章（原文观察到三层嵌套 iframe 的视频嵌入）。
- **普通 URL 的嵌入**：页面没有 oEmbed/Open Graph 标签时，贴进文章也能被嵌（iframe 加载攻击者页），但会被渲染成带灰色边框的"链接预览盒子"，看起来像嵌进去的外部内容（原文截图）。
- **Open Graph 是信任边界**：Open Graph 协议中 `og:video` 标签"告诉嵌入方视频播放器该如何被嵌入"。大多数平台在嵌入前检查 oEmbed/Open Graph 标签来"决定是否嵌入以及以怎样的方式嵌入"——LinkedIn 的嵌入器按页面自报的 `og:video` URL 直接作为视频播放器 iframe 的 src，**不校验该 URL 的域名是否属于白名单视频平台**。
- **攻击构造**：攻击者做一个空 body 的页面，只放：
  `<meta property="og:type" content="video">`、`<meta property='og:video' content="https://<attacker>/linkedin/fakelogin">`、`<meta property="og:video:height" content="450">`。
  把该页面 URL 贴进文章 → LinkedIn 抓取后按 video 类型嵌入 → iframe src 就是攻击者服务器上的假登录页，且没有灰边框。
- **钓鱼页**：用 SnappySnippet（Chrome 扩展复制 DOM+CSS）仿制 LinkedIn 登录页，表单提交时用 JS 读出 email/password（原文以 alert 显示 "Stolen login. Username: … Password: …"）。文章标题可改成 "Oops, something went wrong!" 诱导用户登录。
- **危害边界**：注入的 JS 在跨源 iframe（攻击者域）里执行，读不到 LinkedIn 的 cookie，也操作不了父页面 DOM；但钓鱼成立（页面由 linkedin.com 文章页渲染且无边框），可再配合 `top.location.href` 跳转、BeEF hook、点击劫持。
- **缓存/存储化**：嵌入结果保存在文章内容里，任何人浏览该文章都会渲染攻击者 iframe。

## 触发条件

- 平台有"粘贴链接 → 服务端抓取 URL → 解析 oEmbed/Open Graph → 生成嵌入 iframe"的 unfurl 流程，且普通用户可发布内容（文章/帖子/评论等）。
- 嵌入器信任被抓页面自报的 Open Graph 元数据（`og:type`、`og:video`），并直接把其中的 URL 作为 iframe src，不校验域名是否属于白名单 provider。
- 嵌入结果被持久化保存进内容（存储型）。
- 攻击者能托管任意 HTML 页面与钓鱼页（自有服务器/静态托管）。
- 若平台会把 og:video 渲染为无边框"播放器"而非链接卡片，钓鱼欺骗性更强。

## 利用步骤

1. 打开 LinkedIn 文章编辑器（linkedin.com/post/new，Write an article），点链接图标粘贴一个 YouTube URL，Burp 抓包看 `GET /pulse/api/edit/embed?https%3A%2F%2Fwww.youtube.com%2Fwatch...` 的响应：`embedIframe` 里嵌套的 embed JSON 中有 `data.com.linkedin.treasury.Video.html` → `media.licdn.com/embeds/media.html?src=...&schema=youtube`。
2. 用 SnappySnippet 复制 LinkedIn 登录页的 HTML+CSS，做成假登录页，加 JS 在提交时收集 email/password，上传到攻击者服务器。
3. 做一个只含 OG 标签的空页面（站内如 `/linkedin/embed.html`）：
   `<meta property="og:type" content="video">`、`<meta property='og:video' content="https://<attacker>/linkedin/fakelogin">`、`<meta property="og:video:height" content="450">`，一并上传。
4. 在 LinkedIn 文章编辑器里粘贴该 embed 页面 URL → 服务端抓取并解析 og:video → 以视频播放器形式把 fakelogin 页无边框嵌入文章；保存/发布文章。
5. 把文章链接发给受害者（标题可写 "Oops, something went wrong!"）；受害者在 linkedin.com 文章页内看到高仿登录框，提交即被收集凭证。
6. 后续可加 `top.location.href` 自动跳转、BeEF hook、点击劫持。

## PoC

OG 元数据页面（原文图 13）：

```html
<!DOCTYPE html>
<html>
<head>
  <title>Embed Injection</title>
  <meta charset="utf-8">
  <meta property="og:type" content="video">
  <meta property='og:video' content="https://<attacker>/linkedin/fakelogin">
  <meta property="og:video:height" content="450" />
</head>
<body></body>
</html>
```

钓鱼页里收集凭证的最小 JS（原文 `index.html`）：

```html
<input type="password" id="INPUT_20" name="session_password" placeholder="Password" />
<input type="button" onclick="showPassword()" name="signin" value="Verify" id="INPUT_23" />
<script>
function showPassword() {
  var email = document.getElementById('INPUT_11').value;
  var password = document.getElementById('INPUT_20').value;
  alert("Stolen login. Username: " + email + " Password: " + password);
}
</script>
```

抓包观察到的嵌入请求形态：

```text
GET /pulse/api/edit/embed?https%3A%2F%2Fwww.youtube.com%2Fwatch%3Fv%3D... HTTP/1.1
Host: www.linkedin.com
X-Requested-With: XMLHttpRequest
→ {"embedIframe":"<iframe src=\"https://www.linkedin.com/pulse/api/edit/embed?embed={...}&signature=...\"></iframe>","universal":true}
   （embed JSON 内 data.com.linkedin.treasury.Video.html 指向 media.licdn.com/embeds/media.html?src=...&schema=youtube）
```

## 变体与关联

- 关联：[[web-generic-xss-oembed-provider-proxy-rewrite-stored-iframe-phishing]]（同作者的姊妹篇，oEmbed 未验证嵌入：Embed.ly 按响应内容里的 schema 信任 provider，攻击者用代理转发白名单 Vimeo 页并改写播放器 URL；本卡 sink 是 Open Graph 的 `og:video` 元数据被直接当作 iframe src，攻击者页面自报 og 标签即可，无需代理）。
- 关联：[[web-generic-xss-oembed-whitelist-codepen-arbitrary-js-embed]]（白名单 provider 本身可托管任意 JS）、[[web-generic-xss-wordpress-oembed-iframe-title-attribute-breakout]]（oEmbed 抓到的 HTML 属性逃逸）、[[web-generic-xss-frame-injection-hijacking-iframe-src-top-redirect]]（iframe src 注入后的钓鱼利用）。
- 变体：`og:video` 是"播放器嵌入"分支；`og:image`/`og:audio`/oEmbed `html` 字段对应其它渲染分支，同样可能被信任为可执行内容。
- 变体：同类 unfurl/链接预览流程（聊天工具、社交平台、CMS 的 link preview）都可试探：看是否校验 `og:video`/oEmbed `html` 里 URL 的域名归属。
- 保护边界：跨源 iframe 内 JS 读不到宿主 cookie、动不了父 DOM；要升级为同源 XSS 需平台把嵌入内容直接插入同源 DOM 或给 iframe allow-same-origin。

## 检测与防御

- 防御：不要让用户控制 Open Graph/oEmbed 元数据来决定可执行嵌入；对 `og:video` 等嵌入 URL 同样做 provider 域名白名单，非白名单一律降级为文本/静态链接卡片。
- 防御：嵌入 iframe 加 `sandbox` 与 CSP `frame-src` 白名单；不把任意第三方页面当"视频播放器"渲染。
- 检测：嵌入 iframe 的 src 域与声明 provider 不一致；`og:video` 指向非视频平台域名；文章里出现无边框 iframe 且 src 为外部自建页。
- 审计：unfurl 服务应按最终 URL 的 eTLD+1 校验（而非页面自报元数据）；记录并限制用户内容中嵌入资源的域名分布。
