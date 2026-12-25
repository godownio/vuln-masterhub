---
id: web-generic-open-redirect-hash-concat-window-location
title: '客户端开放重定向：location.hash 去 # 后与 ''http://'' 直接拼接赋给 window.location 未校验域，构造 #www.attacker/phishing-page 即让真实站点跳转钓鱼站'
type: scenario
domain: web
path: web/generic/open-redirect
technique: client-side-open-redirect-hash-concat-window-location
tags:
- open-redirect
- client-side
- location-hash
- window-location
- javascript
- phishing
- web
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1414
  verified_at: '2026-12-20T08:38:23+08:00'
  notes: 已对照原文核对：location.hash.substring(1) 拼 'http://' 赋给 window.location 的代码、正常/攻击 URL 构造、相对路径与 // 拒绝、外链白名单、Referer 校验均与原文一致；原文称 ?#javascript:alert(document.cookie) 可打 DOM XSS 的说法不成立，卡片已在边界注明。
url: /docs/web/generic/open-redirect/web-generic-open-redirect-hash-concat-window-location/
draft: false
kb_aliases:
- 客户端开放重定向
- 客户端 URL 重定向
- location.hash 重定向
- window.location 拼接 http:// 绕过
- hash 重定向钓鱼
- 注销后跳转参数
---

## 一句话结论

当页面脚本把 `location.hash` 去掉 `#` 后直接拼进 `window.location`（如 `window.location = 'http://' + decodeURIComponent(location.hash.substring(1))`）且不校验目标域时，攻击者构造 `http://target/?#www.attackerurl/phising-page`，即可让真实站点在走完自身流程（如注销）后把访问者重定向到攻击者域，构成客户端开放重定向——借可信域名的跳转掩护钓鱼站窃取凭据（也可把受害者引向被挂马页面）。

## 原理

- **易受影响的代码**（原文示例）：

```javascript
var redir = location.hash.substring(1);
if (redir)
  window.location = 'http://' + decodeURIComponent(redir);
```

  设计意图是「注销后把用户重定向到另一个内部页面」，正常 URL 形如 `http://url/?#www.url/login`。
- **缺陷**：脚本对 `redir` 不做任何安全检查——不校验域名、不要求站内路径/相对路径，直接把拼接结果赋给 `window.location`，浏览器随即导航。
- **攻击**：把 `#` 后换成任意主机路径 `#www.attackerurl/phising-page`，拼接后 `window.location = 'http://www.attackerurl/phising-page'`，受害者被导向攻击者页面。
- **为什么是「可信」钓鱼跳转**：重定向由真实应用发起（地址栏起先可信、用户刚在该站操作或注销），与知识库同名路径的反向 Tabnabbing/白名单跳转类似，可显著降低受害者警惕；随后在高仿页收集凭据或投递恶意页。
- **原文给出的缓解**：
  - 重定向函数接收的 URL 只允许站内相对路径，即以单个 `/` 开头；**拒绝以 `//` 开头的 URL**（浏览器会把它当协议相对绝对 URL 跳到外域）；
  - 确需外链时对所有外部 URL 建白名单；
  - 第二层防御：检查重定向请求的 Referer 是否与本站域匹配。

## 触发条件

- 站点前端用 `location.hash`/`location.search` 等可控值构造跳转目标并直接赋给 `window.location`/`location.href`/`location.replace`，无域名白名单、无站内路径约束。
- 页面加载或用户完成某动作（注销、登录、退出）时执行该段脚本。
- 受害者点击/访问构造的链接（可经短链/二维码隐藏 `#` 后的地址）。

## 利用步骤

1. 搜索前端 JS 中读取 `location.hash`/参数并赋给 `window.location` 的代码（形如 `'http://' + decodeURIComponent(...)`）。
2. 确认是否校验目标：是否要求单 `/` 开头 / 白名单（拒绝 `//` 开头）。
3. 无校验时构造 `http://target/?#attacker-domain/phishing-page`，访问后观察跳转结果（是否落在攻击者域）。
4. 准备高仿钓鱼页收集凭据，或挂马/恶意下载页；把恶意链接经站内通知、短链、二维码等送达，借真实站点跳转提升可信度。
5. 若前缀硬编码为 `'http://'`，目标串只需给 `host/path`；若拼接前缀可为空/可控，则可能进一步落到 `javascript:` 伪协议 XSS（见边界）。

## PoC

```javascript
// 易受影响的客户端重定向（原文示例）
var redir = location.hash.substring(1);
if (redir)
  window.location = 'http://' + decodeURIComponent(redir);
```

```text
# 正常用法（跳内部页）：
http://url/?#www.url/login

# 攻击（跳钓鱼站）：
http://url/?#www.attackerurl/phising-page
# → window.location = 'http://www.attackerurl/phising-page'
```

## 变体与关联

- 客户端跳转载体类：`[[web-generic-open-redirect-meta-refresh-svg-onload-vectors]]`（meta refresh 与 SVG onload 的 window.location 跳转）、`[[web-generic-open-redirect-smuggling-301-query-injection-dom-redirect]]`。
- 其他开放重定向卡见 `web/generic/open-redirect` 路径（服务端 302/顺带泄露令牌等）。
- 若代码把可控值直接赋给 location 而不加协议前缀，则升级为 `javascript:` 伪协议 DOM XSS：`[[web-generic-xss-dom-js-scheme-navigation-sink]]`、`[[web-generic-xss-redirect-url-check-indexof-regex-bypass]]`。
- **边界/纠错**：原文进一步称可用 `http://www.url/?#javascript:alert(document.cookie)` 借这段代码打 DOM XSS——但 `'http://' + 'javascript:alert(document.cookie)'` 得到的是 `http://javascript:alert(...)`，不是 `javascript:` 伪协议，现代浏览器不会当脚本执行（该说法不可靠）；只有前缀缺失或被绕过时才可能落到伪协议。
- 变体：拼接前缀可能是 `http://`、`https://`、当前域（`#` 后直接给完整外链则成相对路径绕过，如 `#//evil.com` 这类协议相对地址要看拼接方式）；源可为 hash、query、Referer 等。

## 检测与防御

- 检测：审计 `window.location`/`location.href`/`location.replace`/`location.assign` 赋值来源是否含 `location.hash`/`location.search` 等可控值；URL 中 `#` 后或参数里出现 `://`、域名样式串；网关/DOM 监控拦截带外域 hash 的跳转链接。
- 防御：重定向目标用站点签发/映射的短 token，或严格白名单（允许的域名 + 路径前缀）；只允许以单个 `/` 开头的站内相对路径，明确拒绝 `//`、`/\`（浏览器把反斜杠当斜杠）等协议相对写法；对 `decodeURIComponent` 后的值再校验；外部 URL 仅走白名单；可加 Referer 域校验作第二层。
- 说明：原文为客户端注入入门综述中的一节，只给代码与构造示例，未附实际站点截图；本卡的核心代码与绕过成立，confidence 取 high。
