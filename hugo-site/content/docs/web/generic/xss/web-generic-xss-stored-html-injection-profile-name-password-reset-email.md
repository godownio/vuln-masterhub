---
id: web-generic-xss-stored-html-injection-profile-name-password-reset-email
title: 存储型 HTML 注入经密码找回邮件渲染：用户资料名称字段（customer_name）提交 HTML 标签，找回密码邮件正文把名称按 HTML 解析输出，可伪造表单钓鱼
type: scenario
domain: web
path: web/generic/xss
technique: stored-html-injection-profile-name-email-render
tags:
- html-injection
- stored
- email
- password-reset
- phishing
- profile-field
- web
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1354
  verified_at: '2026-12-17T09:22:42+08:00'
  notes: 已对照原文全文与 4 张图片核对：图 03 为 Burp 拦截 POST /account/details，body 含 customer_name=xxx+<h1>teste</h1>（高亮），Content-Length 507；图 04 为找回密码邮件（no-reply@<打码>.com），正文 Olá, 后渲染出大号 teste；图 01 cookie 面板显示 secure.<打码>.com 的 <打码>_session_id（值 d03483720bfb76bf23469db084a7195e、Expiração 一年、ApenasHttp 勾选、Seguro 未勾选），图 02 为手动写入 Cookie 后进入 Daniel 个人资料页。卡片结论/原理/触发条件/PoC 与原文一致，并已注明原文未给完整源码处为按文意整理。无 CVE、无受影响版本；无 sources/source_url；无比赛名/题目名。dedup 复核：top 候选为 HTML 注入 form 属性劫持、Host 头悬垂标记、反射型表单钓鱼等均非同链，dedup_review 成立。另：文中注销后 Cookie 仍有效的另一半已按 dedup 拒绝并移入 ingest/rejected/drafts/，既有卡 web-generic-auth-logout-session-not-invalidated 同链覆盖，处理正确。
url: /docs/web/generic/xss/web-generic-xss-stored-html-injection-profile-name-password-reset-email/
draft: false
kb_aliases:
- HTML 注入邮件渲染
- 找回密码邮件 HTML 注入
- 资料名称字段 HTML 注入
- customer_name HTML 注入
- 存储型 HTML 注入
- 邮件正文 HTML 注入
---

## 一句话结论

用户资料里的名称字段（例：`customer_name`，POST `/account/details` 提交）可写入未过滤的 HTML 标签；该值在随后触发的“找回密码/重置密码”邮件正文中被原样拼进 HTML 模板、按 HTML 解析输出（插入 `<h1>teste</h1>` 后邮件显示大号“teste”标题）。注册登录用户可借此把任意 HTML 注入系统发出的邮件（可伪造登录/输入表单用于钓鱼），也是“HTML 注入 + 会话问题”组合攻击里把页面篡改展示给受害者的载体。

## 原理

- **输入点**：登录后个人资料编辑接口 `POST /account/details`（请求体含 `customerid=...&customer_name=...&...`，Content-Type 为表单编码）把 `customer_name` 存入用户资料。文章称该参数“容易受到 HTML 注入攻击”——有校验但不拦截 HTML 标签（原文表述：“输入没有按预期验证进行，但是既然必须通过登录帐户来激活HTML代码……”）。
- **输出点（sink）**：触发密码找回（password recovery）后，系统把用户名称拼进找回密码邮件的 HTML 正文（模板里有 “Olá, <name>” 之类的占位）。名称中的 `<h1>teste</h1>` 被邮件客户端按 HTML 渲染成标题——即名称字段的值未做 HTML 实体转义就输出到了 HTML 邮件。
- **为什么成立**：HTML 邮件是有 HTML 解析意义的输出上下文；用户可控字段在页面里可能被过滤/不显示，但在邮件模板里未经转义直接拼接。文章通过 Burp 改包把 `customer_name` 改为带 `<h1>teste</h1>` 的值，再请求找回密码邮件，收到的邮件中出现渲染后的 HTML，确认漏洞。
- **危害与利用**：能在邮件里注入任意 HTML → 可伪造"只有用户能看到"的表单/提示做钓鱼（文章原意）；如果邮件含敏感值（如重置 token、新密码），也可用悬垂标记/表单属性等手法外带（属延伸）。
- **组合语境（原文）**：作者把它与会话 Cookie 劫持组合——攻击者登上受害者账户后在 `customer_name` 注入自定义 HTML（伪装成表单），受害者在另一设备重新访问账户时会看到攻击者定制的内容；作者也承认该组合“需要受害者配合，钓鱼也许能突破这个限制”。

## 触发条件

- 存在可写入的用户资料字段（如 `customer_name`），登录后通过 `/account/details` 等接口提交。
- 该字段被拼进 HTML 邮件模板（找回密码/通知类邮件）且未做 HTML 转义。
- 能触发对应邮件（如请求密码找回）。

## 利用步骤

1. 登录测试账户，打开资料编辑，抓取 `POST /account/details` 请求（带 Cookie 与会话）。
2. 用 Burp 拦截，把 `customer_name` 改为 `xxx+<h1>teste</h1>`（或想注入的 HTML），放行保存。
3. 触发密码找回/重置邮件（对自己账户请求找回密码），在邮箱里查看邮件：名称处的 HTML 标签被渲染（出现大号 teste 标题），确认 HTML 注入成立。
4. 按需注入更复杂的 HTML（如仿冒表单/链接），用于钓鱼或配合其它漏洞（如会话问题、悬垂标记）进一步利用。

## PoC

```http
POST /account/details HTTP/1.1
Host: secure.<target>.com
Cookie: <session cookie>
Content-Type: application/x-www-form-urlencoded

customerid=<id>&customer_name=xxx+<h1>teste</h1>&...
```

随后对同一账户触发“找回密码”邮件，邮件正文显示：

```html
Olá,

<h1>teste</h1>
```

（原文截图：邮件主题/发件人为 no-reply@<target>.com，正文出现渲染后的 teste 标题。）

## 变体与关联

- HTML 注入后的进阶利用（无脚本场景）：[[web-generic-csrf-html-injection-form-attribute-hijack-token-exfil]]（form* 属性劫持既有表单外带 token）、[[web-generic-xss-frame-injection-hijacking-iframe-src-top-redirect]]（frame injection）。
- 邮件场景的 HTML 注入外带敏感值：[[web-generic-auth-host-header-dangling-markup-password]]（悬垂标记窃取重置邮件中的新密码）。
- 原文的另一半（注销后会话 Cookie 仍有效）与既有卡 [[web-generic-auth-logout-session-not-invalidated]] 同场景，未另建卡。

## 检测与防御

- 输出编码：用户可控字段写入 HTML 邮件模板时一律做 HTML 实体转义（`htmlspecialchars`/等价），不要把名称等字段直接拼进 HTML 正文。
- 输入校验：资料字段限制字符集（如名称只允许字母数字空格），拒绝 `<`/`>`。
- 邮件模板用成熟模板引擎并默认转义；发信前做一次 HTML 清洗（白名单）。
- 检测：审计邮件模板里未转义的变量；对资料字段出现 HTML 标签的请求告警。
