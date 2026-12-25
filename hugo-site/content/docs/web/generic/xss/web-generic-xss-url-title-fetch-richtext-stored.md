---
id: web-generic-xss-url-title-fetch-richtext-stored
title: URL 自动抓取 title 回填富文本未转义存储型 XSS：在社区帖文发布自建页面链接，服务端爬取远程 <title> 文本当 HTML 渲染，title 里的 HTML/JS 在浏览帖子的用户浏览器执行
type: scenario
domain: web
path: web/generic/xss
technique: url-title-fetch-rich-text-stored-xss
tags:
- xss
- stored-xss
- rich-text
- link-preview
- url-fetch
- title
- html-injection
- dnslog
- web
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1517
  verified_at: '2026-12-22T08:32:57+08:00'
  notes: 已对照原文核对：服务端抓取帖文 URL 的远程 title 回填正文、DNS 回连确认来源为平台服务器、同 URL 缓存需换子域、cookie 仅两项、蠕虫思路与原文一致；原文 8 张外链图未下载，payload 按同类最小等价给出并已注明非原文逐字；卡内无厂商/产品名；未设 affected_versions；未实机复现。
url: /docs/web/generic/xss/web-generic-xss-url-title-fetch-richtext-stored/
draft: false
kb_aliases:
- URL 自动抓取 title XSS
- 链接 title 抓取 存储型 XSS
- 富文本 链接 标题 回填 XSS
- 服务端爬取页面标题 XSS
- 帖文链接预览 XSS
- link title fetch stored xss
- 远程 title 未转义 XSS
- DNSlog 确认服务端抓取
---

## 一句话结论

社区/圈子类平台在用户帖文中贴入 URL 后，会由服务端主动抓取该 URL 并爬出远程页面的 `<title>` 文本回填显示在帖子正文里；如果平台把这段 title 当作 HTML 拼进页面而不做转义，攻击者在自己 VPS 页面写一个带 HTML 注入 payload 的 `<title>`（如 `<title><img src=x onerror=alert(1)></title>`），再把链接贴进帖子，抓取结果就会以存储型 XSS 在浏览该帖的用户浏览器里执行。原文用 DNS 回连确认了抓取来自平台服务器（不是攻击者 IP），并发现同 URL 有缓存（需换子域/路径才能重新触发抓取），最后确认页面只带两个 cookie、防御无关痛痒。

## 原理

- **服务端抓取**：平台为了方便贴 URL 展示预览，会在用户提交带链接的帖文后由自己的服务器去请求该 URL 并解析页面标题（原文：链接贴进去后"平台自己会主动去解析这个东西，然后爬出来远程站点的 title，显示在界面"）。这一步本质上是一次服务端 URL 抓取，天然带有 SSRF 面。
- **数据流回页面**：抓到的 title 会被回填进帖子的正文/富文本容器。title 来自攻击者完全控制的远程页面，属于不可信输入；若平台直接以 HTML 形式插入（innerHTML/服务端模板不转义），标题里的标签和事件属性会被浏览器当 HTML 解析——`<img src=x onerror=…>`、`<svg onload=…>` 之类即触发 JS。
- **为什么放 `<title>` 里能带标签**：HTML 解析器把 `<title>` 当 RCDATA，内部 `<img …>` 等标签只会被当成纯文本；平台爬取的是 title 的文本（相当于 title 文本原样），于是 `<img src=x onerror=alert(1)>` 这串文字就被原封不动搬进平台页面，再被平台当 HTML 解析成真标签。
- **存储型**：抓取结果随帖子内容保存，之后每个打开该帖的用户（包括管理员/审核员）都会命中，不需要再访问攻击者服务器；原文还指出可做"蠕虫"式扩散（帖子自动被浏览/转发）。
- **DNS 回连验证**：把带唯一子域的 URL 贴进帖子并用 DNS 回连日志平台观测，若收到解析请求且来源 IP 不是自己的而是平台的，就说明抓取由服务端发起、不是浏览器；这同时确认了出网能力（SSRF 的前置）。原文第一次没看到请求，分析后确认平台有缓存：完全相同的 URL 不再爬取，换一个子域（`xxx1.…`）后立即看到回连。
- **cookie 面**：作者随后检查 XSS 可读到的 cookie，只有两个且"无关痛痒"——说明该平台会话凭据可能 HttpOnly 或未登录态，直接影响取决于受害者身份（管理员浏览时危害更大）。

## 触发条件

- 目标平台有"发帖/评论里贴 URL → 服务端抓取 → 回填预览（title）"的 unfurl/预览功能，且普通用户可发布内容。
- 抓取到的 title 未经 HTML 转义就渲染回页面（或放进富文本编辑器的 HTML 中）。
- 服务端能访问攻击者托管的页面（可出网）。
- 链接未被缓存过（或用子域/路径/参数变体保证是"新 URL"）。
- 攻击者能提供一个 <title> 中带 HTML payload 的页面。

## 利用步骤

1. 确认服务端抓取：注册/使用 DNS 回连日志平台，拿到一个唯一子域；在帖子里贴入 `http://<唯一子域>.<dnslog域>/`，观察是否收到来自平台服务器 IP 的 DNS 请求（原文现象：回连 IP 不是自己的 IP，而是平台的 IP）。
2. 弄清缓存：原文直接贴已测试过的 URL 不再触发抓取（同 URL 缓存）；复测/重新触发时换子域、路径或加随机参数。
3. 构造 payload：在自己 VPS 上放页面，其 title 写 HTML 注入内容，例如 `<title><img src=x onerror=alert(document.domain)></title>`（也可换 `<svg onload=…>`）；注意 title 里写的是让平台爬回去的"文本"，不能依赖自身页面执行。
4. 把 payload 页面 URL 贴进发帖输入框，等平台抓取并回填；保存/刷新/让其他账号（最好管理员/审核员）打开该帖——若弹窗/执行即存储型 XSS 成功。
5. 查看可读 cookie/会话：原文检查到只有两个 cookie、"都是无关痛痒的防御"；按受害者身份继续做会话劫持/CSRF 等；若要扩散可利用存储型特性（让帖子自身再携带链接，形成"爬遍"的蠕虫思路）。

## PoC

攻击者 VPS 上的页面（唯一需要的文件）：

```html
<!-- http://attacker.example/xss.html -->
<meta charset="utf-8">
<title><img src=x onerror=alert(document.domain)></title>
```

步骤（原平台 UI 换成等价流程）：

```text
1. 发帖：正文贴入 http://attacker.example/xss.html（全新 URL，避开缓存）
2. 等平台服务端抓取 → 回填 title
3. 重新打开该帖 / 换账号或管理员查看 → title 被当 HTML 解析 → onerror 执行
```

DNS 回连确认（原文法）：

```text
贴 http://<随机子域>.<dnslog 平台>/
→ 回连日志中出现：来源 IP = 平台服务器（不是攻击者本机），请求时间 = 发帖后数秒
→ 换一个子域重复，确认不是缓存
```

（原文 payload 页面与执行截图在正文外链图片中，本文未能读取图片内容；上面是按原文描述的同类最小 payload 复现。）

## 变体与关联

- 同流程的其它元数据：除 `<title>` 外，`og:title`/`og:description`/description/meta 等被抓取展示的字段若未转义同样能注入；抓取链路解析 Open Graph 时还会有其它信任问题：[[web-generic-xss-opengraph-og-video-embed-trust-stored-iframe-phishing]]、[[web-generic-xss-opengraph-og-video-mediaelement-ogvideourl-stored]]、[[web-generic-xss-oembed-provider-proxy-rewrite-stored-iframe-phishing]]。
- 服务端抓取本身是 SSRF 面：[[web-generic-ssrf-url-fetch-render-remote-svg-xss-file-read]]（URL 抓取回显转同源 XSS）、[[web-generic-ssrf-blind-logo-grabber-302-gopher-redis-reverse-shell]]（logo/标题抓取接口的 SSRF 升级）；本文只把它当 DNS 回连的侦察手段。
- 变体：短信/邮件/IM 的链接预览（WhatsApp/Slack/Telegram 类）常是同一类 unfurl 逻辑；富文本编辑器保存后再展示、评论/私信等都会命中。
- 复现要点：同 URL 有缓存需换变体；抓取可能在提交后异步进行（原文等一会儿才看到）；payload 在 title 内是文本、在平台页面上才变成 HTML。
- 边界：平台对 title 做实体编码/只填到 textContent/预览里不插 HTML 时失效；抓取带标签剥离时可能被过滤；需要平台能访问攻击者 URL。

## 检测与防御

- 防御：对抓取回来的 title/description 做 HTML 输出编码（`<>&"'`），用 textContent 写入而不是 innerHTML；对抓取做 SSRF 防护（协议/主机/内网地址阻断、出网白名单）；对帖文外链预览加 CSP 限制内联脚本；会话 cookie 设 HttpOnly + SameSite。
- 检测：抓取日志里同一用户短时间内提交大量外链/高频变体子域（换 URL 绕缓存的探测特征）；渲染后的页面 title 字段出现 HTML 标签；CSP 报告或 WAF 告警请求体中候选预览字段含 `<img`/`<svg`/`onerror` 等。
- 审计：凡是"服务端抓取用户 URL 得到的文字 → 回填到页面"的 unfurl 流程，都要按不可信输入处理。
