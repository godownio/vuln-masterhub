---
id: web-generic-xss-email-to-slack-files-stored-xss
title: 邮件发送到 Slack 的 HTML 正文未过滤：files.slack.com 以 text/html 直接回显形成存储型 XSS 与载荷托管
type: scenario
domain: web
path: web/generic/xss
technique: email-to-slack-html-file-stored-xss
tags:
- xss
- stored-xss
- email
- slack
- file-upload
- phishing
- payload-hosting
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V986
  verified_at: '2026-11-21T02:13:56+08:00'
  notes: 已对照原文及图07-09核对：Send to Slack 把纯文本邮件HTML正文原样存储于files.slack.com，url_private以text/html返回不强制下载，构成slack.com信任域存储型XSS并用作RCE载荷托管；原理/触发条件/步骤与原文一致；卡内核查无来源字段/原文链接/署名信息；原文对该服务端行为未标注版本，不设affected_versions；未执行PoC。
url: /docs/web/generic/xss/web-generic-xss-email-to-slack-files-stored-xss/
draft: false
kb_aliases:
- Send to Slack XSS
- files.slack.com 存储型 XSS
- 邮件 HTML 上传 XSS
- Slack 信任域 XSS
- 邮件转文件 text/html 回显
---

## 一句话结论

通过 "Send to Slack" 把邮件投递到工作区时，Slack 会把邮件正文原样保存为 files.slack.com 上的文件，不做 HTML 过滤，并在访问 `url_private` 时以 `text/html` 直接渲染、不强制下载；攻击者只需用纯文本方式发一封正文为 HTML 的邮件，就能在 Slack 官方信任域 `*.slack.com` 上获得任意 HTML/JS 执行，用于钓鱼、伪造页面或托管后续 RCE 链的 JS 载荷。

## 原理

- 邮件转 Slack（Send to Slack）功能把整封邮件（含 HTML 正文）保存为工作区文件，正文按 `text/html` 原样存储，未做标签过滤或转义。
- files.slack.com 返回的响应是 `Content-Type: text/html`，且没有 `Content-Disposition: attachment`，浏览器与 Electron 内嵌视图会直接渲染而非下载；这与正常附件默认下载的行为不同，是 XSS 成立的关键。
- `*.slack.com` 被用户、客户端和同源策略视为受信任来源：在该域执行的脚本继承 slack.com 源，可渲染任意页面做凭据钓鱼，也可被 Slack Desktop 的应用内窗口直接加载（见关联 RCE 卡）。
- 该通道不需要工作区成员权限或特殊接口：只要知道 Send to Slack 的收件地址（通常在工作区设置/帮助中公开），任何外部人员都能向 files.slack.com 写入受控 HTML。
- 文章用它托管 RCE 载荷：注入的 `<area href="https://files.slack.com/files-pri/{TEAM}-{FILE}/link" target="_self">` 点击后同窗口加载该 HTML 并执行脚本，替代攻击者外部域名。

## 触发条件

- 目标工作区启用了邮件转 Slack（Send to Slack），且收件地址可获取。
- 攻击者能用纯文本邮件发送 HTML 正文（多数邮件客户端的"纯文本模式"，如 macOS Mail 的 CMD+SHIFT+T）。
- files.slack.com 对邮件生成的文件不做 HTML 净化、不强制下载、不设置隔离源。
- 受害者（或应用内窗口）访问该文件的 `url_private` 链接。

## 利用步骤

1. 从工作区设置/帮助页获取 Send to Slack 的邮件地址。
2. 用邮件客户端切到纯文本模式，正文写入 HTML payload（如读取 localStorage 的脚本或 RCE 页）。
3. 发送邮件到该地址；Slack 把它转为文件并出现在频道/私聊中。
4. 通过消息上的 "open original" 链接，或对邮件文件 id 调用 `/api/files.info`，取得 `url_private`。
5. 直接访问 `url_private`：页面以 text/html 渲染并执行脚本（例如 `alert(JSON.stringify(localStorage))` 证明同域执行）。
6. 把该 URL 作为 Slack Post HTML 注入中的 `area href` 目标，与 Electron preload 覆盖链组合，完成桌面端 RCE。

## PoC

```text
# 邮件客户端切纯文本模式，正文：
<html>
<body>
<script>
alert('XSS on ' + document.domain)
</script>
</body>
</html>
```

```http
GET /files-pri/<TEAM_ID>-<FILE_ID>/link HTTP/1.1
Host: files.slack.com

HTTP/1.1 200 OK
Content-Type: text/html
# 响应体为邮件正文 HTML，脚本在 slack.com 源下执行
```

## 变体与关联

- 变体：其他"邮件转帖子/工单/笔记/知识库"功能若把 HTML 正文原样存储并以 text/html 回显，同样可形成存储型 XSS；检测点是 Content-Type、Content-Disposition 与独立源。
- 变体：SVG/HTML 附件、富文本邮件签名、日历邀请描述等都可能成为受控 HTML 的载体，需看服务端是否强制下载/净化。
- 关联：[[web-generic-xss-slack-post-area-map-electron-preload-rce]]（本 XSS 作为该 RCE 链的载荷托管与跳转目标）。
- 关联：[[web-generic-xss-csp-self-uploaded-js-same-origin-script]]（同源上传内容被当作脚本执行的通用模式）、[[web-generic-xss-yxcms-html-in-html-out-decode-stored-xss]]（HTML 原样存储回显的同类问题）。
- 影响边界：需要在受信任域渲染且缺乏隔离；若文件从独立不可信域提供、或强制 attachment 下载，则只能存储不能执行。

## 检测与防御

- 检测：上传 HTML/邮件文件后请求其 URL，检查 `Content-Type` 是否为 `text/html`、是否缺少 `Content-Disposition: attachment`、是否缺少 `X-Content-Type-Options: nosniff` 与 CSP。
- 检测：files.slack.com 等信任域返回用户可控 HTML 的行为；邮件转 Slack 生成文件的 MIME 与渲染策略。
- 防御：用户上传内容统一从独立不可信域（不同 origin）提供并强制下载；对 HTML/SVG 做白名单净化或用纯文本渲染邮件正文。
- 防御：为文件域设置严格 CSP、`X-Content-Type-Options: nosniff`、`Content-Disposition: attachment`；不要把用户内容放在与主应用共享 cookie/源的域名下。
