---
id: web-generic-xss-xhcms-download-page-title-reflected
title: 熊海CMS download.php 的 page 参数反射型 XSS：闭合 title 标签后注入 script
type: scenario
domain: web
path: web/generic/xss
technique: xhcms-download-title-context-reflected-xss
tags:
- php
- xss
- reflected-xss
- cms
- source-audit
- xhcms
- title-context
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V873
  verified_at: '2026-11-16T19:43:11+08:00'
  notes: 已对照 9877 原文与 img/09-10：download.php line12 $yemas=$_GET['page']、line14 $yema=' - 第 $yemas 页'、line24 title 内 <?php echo $yema ?> 原样输出；payload ?r=download&page=</title><script>alert("/xss/")</script><title> 实际弹窗 /xss/，均与卡一致；已把源码引文修正为截图中的 $navs['name'] 与 - <?php echo $info['name']?> 完整行。dedup：与同 CMS contact.php 正文 <img onerror> 反射卡为不同输出上下文（title RCDATA 需闭合 + 补 title 吞尾），与 adset textarea 分卡先例一致，非同链；dup-scan 报告未覆盖本卡。未验证点：未实机复现；不同浏览器 RCDATA 解析与 CSP 影响未测。原文未给出受影响版本区间（截图环境 xhcm_v1.0/PHP 5.3.29 仅为搭建环境），未设 versions。
url: /docs/web/generic/xss/web-generic-xss-xhcms-download-page-title-reflected/
draft: false
kb_aliases:
- 熊海CMS download XSS
- xhcms page 参数反射型 XSS
- title 标签闭合 XSS
- </title><script> 注入
---

## 一句话结论

熊海CMS 的 `files/download.php` 把 `$_GET['page']` 拼进 `$yema = " - 第 $yemas 页"` 后直接在 `<title>` 内 `echo` 输出且未做 HTML 编码；由于 `<title>` 是 RCDATA 元素，普通标签不会执行，需要先用 `</title>` 闭合，再注入 `<script>` 并补一个 `<title>` 吞掉模板尾部，`?r=download&page=</title><script>alert("/xss/")</script><title>` 即可弹窗，构成反射型 XSS。

## 原理

- **源码链路**：`files/download.php` 顶部 `$yemas=$_GET['page']; if ($yemas<>""){ $yema=" - 第 $yemas 页"; } else { $yema=""; }`，随后模板中 `<title><?php echo $navs['name'];?><?php echo $yema ?> - <?php echo $info['name']?></title>` 原样输出。用户输入未经 `htmlspecialchars` 等 HTML 编码。
- **title 上下文**：浏览器把 `<title>` 内的内容按 RCDATA 解析，`<script>`、`<img onerror>` 等标签在 title 内只是文本，不会执行。因此通用向量 `"><script>` 在这里无效，必须先闭合 `</title>` 跳出 title，再注入可执行标签。
- **payload 结构**：`</title>` 结束标题 → `<script>alert("/xss/")</script>` 执行 → `<title>` 重新开启标题，把模板后续的 `</title>` 与页面剩余部分吸收为标题文本，避免破坏页面结构。文章截图显示弹窗 `/xss/`。
- **为什么成立**：single-entry 路由 `index.php?r=download` 直接 include `files/download.php`，`page` 参数无过滤直达输出点；`page` 只影响标题中的页码文案，属于典型「数据被拼进 HTML 文本节点」的反射型 XSS。
- **危害**：无需登录即可诱导受害者访问，可窃取 Cookie（若未设 HttpOnly）、以受害者身份发起操作或钓鱼。

## 触发条件

- 目标为熊海CMS/xhcms，`?r=download` 页面可访问（下载页无需登录）。
- `page` 参数可原样传入并被输出到 `<title>`，服务端未做 HTML 编码或 CSP 限制内联脚本。
- 受害者浏览器访问构造好的 URL。

## 利用步骤

1. 访问 `/?r=download&page=</title><script>alert("/xss/")</script><title>`，确认弹出 `/xss/`。
2. 将 `alert` 替换为窃取会话或发起后台操作的 JS；可配合 URL 编码/短链伪装。
3. 若各页面共用 `page` 参数，可复用同一闭合方式测试其他输出 title 的点位。

## PoC

```http
GET /?r=download&page=%3C%2Ftitle%3E%3Cscript%3Ealert(%22%2Fxss%2F%22)%3C%2Fscript%3E%3Ctitle%3E HTTP/1.1
Host: target
```

未编码形式：

```text
/?r=download&page=</title><script>alert("/xss/")</script><title>
```

## 变体与关联

- 若目标过滤 `script`，可用 `</title><svg onload=alert(1)>` 等事件型标签；若过滤 `</title>` 可尝试大小写/注释绕过（取决于具体过滤器实现）。
- 关联：`web-generic-xss-xhcms-contact-reflected-manageinfo-stored`（同 CMS 的 contact `page` 参数反射 XSS 与后台资料设置存储型 XSS，输出上下文为正文而非 title）；`web-generic-auth-xhcms-cookie-user-nonempty-admin-bypass`（同 CMS 的后台鉴权绕过）。
- 边界：若模板对 `$yema` 做了 `htmlspecialchars`、或启用严格 CSP，本向量失效；title 内直接放 `<script>` 不会执行，必须闭合 title。

## 检测与防御

- **检测**：请求参数中出现 `</title>`、`<script`、`onerror=`、`onload=` 等 HTML 标签特征；响应中 `<title>` 内出现用户可控内容。
- **防御**：输出时对 `$yema` 使用 `htmlspecialchars($v, ENT_QUOTES, 'UTF-8')`；`page` 参数强转整数（页码只允许数字）；设置 CSP 禁止内联脚本；Cookie 加 `HttpOnly` 降低窃取收益。
- **响应**：排查访问日志中标题闭合型 payload 的请求及其来源 IP、后续是否伴随会话劫持行为。
