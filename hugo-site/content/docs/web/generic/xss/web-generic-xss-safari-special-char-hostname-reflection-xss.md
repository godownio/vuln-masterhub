---
id: web-generic-xss-safari-special-char-hostname-reflection-xss
title: Safari 允许域名含特殊字符：Host 头/主机名被反射进 HTML（form action 属性、jQuery .html、Apache 404 错误页）即得反射 XSS，%0C 拆关键字绕过滤
type: scenario
domain: web
path: web/generic/xss
technique: safari-special-char-hostname-reflection-xss
tags:
- xss
- safari
- host-header
- hostname
- reflected-xss
- wildcard-dns
- browser-quirk
- formfeed
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1357
  verified_at: '2026-12-17T11:04:28+08:00'
  notes: 已对照原文全文与 1 张截图核对：Safari 允许域名含特殊字符、dig/requests 筛通配符域名脚本、form action 属性注入（onfocusin 与 %0c 拆字）、jQuery .html() 主机名回显与 hash 承载脚本 payload、Apache 404 错误页 Server at <host> Port 80 注入（截图 01 吻合）、%00–%FF 枚举思路均与原文一致；原文未给受影响版本区间，affected_versions 保持省略；CVE 无；domain=web 与 path 首段一致；无比赛名/题目名/靶场名/来源 URL/文章 ID；未在本机复现。
url: /docs/web/generic/xss/web-generic-xss-safari-special-char-hostname-reflection-xss/
draft: false
kb_aliases:
- Safari 特殊字符域名 XSS
- Safari Host 头 XSS
- 主机名反射 XSS
- 域名注入 XSS
- form action 主机名注入
- 通配符域名 Host 反射
---

## 一句话结论

Safari 是少数允许域名（Host 头）中含特殊字符的浏览器：只要站点把 Host/主机名原样反射进 HTML——登录表单的 `action` 属性、jQuery `.html()` 渲染的页面、Apache 404 错误页的 `Server at <host> Port 80`——就能用 `"onfocusin="alert(1)"d="`、`<script>eval(location.hash.substring(1))` 这类 payload 在 Safari 中打出反射 XSS；服务端过滤关键字时用 `%0c`（换页符）拆字（`onfo%0ccusin`），浏览器仍解析为 `onfocusin`。

## 原理

- **浏览器差异：Safari 接受含特殊字符的域名**。多数浏览器会把非法字符判为无效域名或拒绝请求，Safari 则允许主机名里出现特殊字符，并把这样的主机名原样带进 Host 头与页面回显点。这是本文所有案例的共同前提（Safari 主机名解析宽容的另一种表现见 CORS 反引号卡）。
- **前提：通配符 DNS + host 反射点**。原作者先用 `dig asdf.<domain> +short` 筛出支持通配符解析的域名（约 80 个），再用 Python 请求 `http://asdf.<domain>` 并过滤掉重定向回主域的（剩不到 50 个），逐个寻找把主机名回显进 HTML 的位置；不少页面会对非常规字符直接报服务器错误，或把 host 编码。
- **反射点 1：登录表单 `action` 属性**。某子域即服务的登录页为
  `<form action="https://subdomain.chatservice.com" method="post">`，主机名直接进了 `action` 属性。Safari 允许 host 带 `"` 等字符 → 闭合属性并追加事件属性：`"onfocusin="alert(1)"d="`（`onfocusin` 与 `onfocus` 不同，在输入框被监控的场景下也能触发）。
- **绕过服务端过滤：%0C 拆关键字**。该服务会自行删除部分字符、也会拦 XSS 关键字；改用 `"onfo%0ccusin="alert(1)"d="`——`%0c` 解码为换页符，是 HTML 空白，属性名 `onfo<FF>ccusin` 被浏览器按 `onfocusin` 解析，同时绕开对关键字串的匹配。
- **反射点 2：jQuery `.html()` 回显主机名**（某电商 SaaS）：在 `*.shopify.com` / `*.myshopify.com` 通配域上，先用带句点的域名（如 `hehehe.shopify.com./`）试探并绕过其 host 正则校验；host 被 jQuery 的 `.html()` 写进页面 → payload：
  `http://as<script>eval(location.hash.substring(1));df<!--.sectest42.shopify.com./#alert(document.domain)`
  该服务对非空格字符（含 `%0c`）直接拒绝响应，所以走不了填充符路线，但 `<script>` 直接可用，JS 从 `location.hash` 取后续脚本。平台未给赏金，理由是 `myshopify.com` 子域本就允许客户上传任意内容，子域上执行脚本不额外增大风险。
- **反射点 3：Apache 404/错误页**。错误页里 `<address>Apache/2.2.3 (CentOS) Server at <host> Port 80</address>` 的 host 未转义，子域特殊字符直接进入 HTML（截图显示 `Server at hellotest"... Port 80` 处被注入）——经典的错误页 host 注入 XSS。
- **限制**：整个手法只在 Safari 成立，且要绕过站点的 XSS 检查；原作者另写了脚本枚举 `%00`–`%FF` 确认服务端没有过滤掉可用字符。
- **为什么是"场景"**：host 反射点广泛存在于表单 action、JS innerHTML、错误页、统计/日志页面；只要目标有通配符域名 + 任一 host 回显点，就能在 Safari 用户身上零交互反射 XSS（钓鱼链接即可让 Safari 访问 `http://<含特殊字符的主机名>/`）。

## 触发条件

- 浏览器为 Safari（macOS/iOS）——只有它接受主机名中的特殊字符。
- 目标域支持通配符 DNS（任意子域解析到同一站点），且站点把 Host/主机名回显进 HTML 且未做 HTML 转义（form action、JS 的 innerHTML/`.html()`、错误页等）。
- 回显的 host 能通过服务端字符过滤（不行就用 `%0c` 等空白填充，或换反射点、换可用字符）。
- 受害者（Safari 用户）访问攻击者构造的含特殊字符的域名。

## 利用步骤

1. 用 `dig asdf.<domain> +short` 找支持通配符的域名，再请求 `http://asdf.<domain>` 过滤掉重定向回主域的，得到候选。
2. 对候选逐个找 host 回显点：登录表单 action、jQuery `.html()` 渲染、Apache 404 错误页等。
3. 构造含特殊字符的主机名在 Safari 中访问：属性注入用 `"onfocusin="alert(1)"d="`；能在 HTML 主体注入时可直接 `<script>…`（配 `location.hash` 承载脚本）。
4. 服务端有过滤/删字符时：用 `%0c` 拆关键字（`onfo%0ccusin`）或脚本枚举 `%00`–`%FF` 找可用字符。
5. 在 Safari 会话内执行 JS（如 `#alert(document.domain)` 验证），进一步读 DOM、发同源请求或外带数据。

## PoC

```text
# 案例 1：form action 属性注入
"onfocusin="alert(1)"d="
"onfo%0ccusin="alert(1)"d="        # %0c 换页符拆关键字，浏览器解析为 onfocusin

# 案例 2：jQuery .html() 回显主机名（hash 承载脚本）
http://as<script>eval(location.hash.substring(1));df<!--.sectest42.shopify.com./#alert(document.domain)

# 案例 3：Apache 404 错误页 host 反射（Server at <host> Port 80 处注入）

# 探测脚本（找通配符域名）
dig asdf.<domain> +short
requests.get("http://asdf." + domain, verify=False)  # 重定向回主域则跳过
```

## 变体与关联

- `%0c` 等填充符拆关键字：[[web-generic-xss-html-tag-filler-waf-regex-bypass]]、[[web-generic-xss-filter-bypass-encoding-obfuscation]]。
- hostname 反射 + %0C + hash eval 的 Bot 场景：[[web-generic-xss-hostname-reflection-formfeed-svg-hash-eval]]。
- 请求头回显未转义：[[web-generic-xss-request-header-html-attribute-breakout]]。
- Safari 主机名缓存/解析宽容：[[web-generic-cors-safari-backtick-hostname-parser-whitelist-bypass]]。
- 同文另一卡（Safari 证书错误页 hostname 注入）：[[web-generic-xss-safari-certificate-error-page-hostname-injection-cve-2018-4133]]。
- 变体：host 还会进 redirect Location、日志/统计页、邮件模板；有 WAF 时优先换反射点，或换不受过滤的字符。

## 检测与防御

- 不把 Host 头原样写进 HTML：表单 action 用相对路径或服务端白名单域名；所有回显做 HTML 转义。
- 对 Host 做严格白名单（只允许本站域名），拒绝含非字母数字/-/./: 的 Host。
- 检测：Host 含引号、`<`、`>`、`%0c` 等字符的请求；错误页/日志页面出现未转义 host 的访问记录。
