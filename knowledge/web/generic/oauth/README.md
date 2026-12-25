# OAuth

## 这层是什么

OAuth/OIDC 流程缺陷、redirect_uri 与 token 泄露。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [OAuth access_token 未校验签发应用（appkey/aud）：攻击者自建应用骗取 token 后劫持他人账号](web-generic-oauth-token-appkey-issuer-unverified-cross-app-reuse.md) | verified | high | 2026-11-18 |
| [OAuth access_token 窃取：redirect_uri 穿越到同站评论表单代理页，利用 parent.postMessage(location.href,'*') 泄露 fragment token](web-generic-oauth-token-theft-postmessage-proxy-page.md) | verified | high | 2026-11-08 |
| [OAuth initData.do 票据换发只认客户端 cookie：换成受害者的 mck/meta-key 换到受害者 ticket，访问回调 URL 无凭证登录（含 FlightHub appId=store 变体）](web-generic-oauth-initdata-mck-cookie-ticket-swap-account-takeover.md) | verified | high | 2026-12-20 |
| [OAuth redirect_uri 只校验主域放行任意子域：在可控制内容的子域放图片，回调 URL 的 code/state 经 Referer 泄露给攻击者](web-generic-oauth-subdomain-redirect-uri-referer-code-leak.md) | verified | high | 2026-12-14 |
| [OAuth redirect_uri 把 .php 改成同名目录追加静态 JS：代理页 postMessage('*') 泄露 fragment access_token（Facebook xd_arbiter）](web-generic-oauth-redirect-uri-pathinfo-proxy-js-postmessage-token-leak.md) | verified | high | 2026-12-14 |
| [OAuth redirect_uri 未做白名单校验：把管理员授权码重定向到攻击者服务器并重放登录（账户接管）](web-generic-oauth-arbitrary-redirect-uri-code-theft.md) | verified | high | 2026-11-08 |
| [OAuth SSO state 为可解析 Base64 JSON 且服务端按其中 oauthRedirectUrl 回跳：借登录 redirectUrl 通配子域与遗留子域 XSS 窃取第三方 SSO 令牌接管账号](web-generic-oauth-state-json-oauthredirecturl-sso-token-xss-redirect.md) | verified | high | 2026-12-18 |
| [OAuth state 不是不透明随机值而是可解析 JSON：前端按 state 中的 hassUrl 把授权码 POST 给攻击者](web-generic-oauth-state-json-hassurl-code-leak.md) | verified | high | 2026-11-11 |
| [OAuth 回调主机取自 Referer + 登录 CSRF：受害者身份 token 被送到攻击者域，重放登录即接管账号（TikTok careers 案例）](web-generic-oauth-referer-callback-host-token-leak-login-csrf-ato.md) | verified | high | 2026-11-18 |
| [OAuth 回调域 XFrame 代理页 postMessage 请求转发：origin 拼接缺斜杠被 @ userinfo 劫持到攻击者域，CORS 预检放行后 Authorization 头中的 access_token 被窃取](web-generic-oauth-postmessage-xframe-proxy-url-concat-userinfo-token-leak.md) | verified | high | 2026-12-22 |
| [OAuth 回调白名单包含可被劫持子域：接管子域后把授权回调指向受控页面，截获 code/token 泄露](web-generic-oauth-redirect-whitelist-hijacked-subdomain-token-theft.md) | verified | medium | 2026-12-20 |
| [OAuth 回跳参数 s_url 尾部追加 %23/%3f/%20 绕过校验：token 被拼到 # 之后落入 fragment，登录失败且 token 留在 location.href](web-generic-oauth-redirect-param-trailing-hash-fragment-token.md) | verified | high | 2026-12-19 |
| [OAuth 回跳地址白名单绕过致授权码泄露与账号劫持：前缀白名单下的 userinfo@/形似域，及两步 host 提取与浏览器解析不一致](web-generic-oauth-redirect-uri-prefix-userinfo-two-step-host-bypass.md) | verified | high | 2026-12-14 |
| [OAuth 扫码绑定/登录无二次确认：二维码钓鱼绑定受害者微信接管账号](web-generic-oauth-qr-bind-no-confirm-phishing.md) | verified | medium | 2026-11-08 |
| [OAuth 授权码窃取链：存储型 XSS + postMessage 泄露 code + SSO 绑定提权 + XXE 读文件](web-generic-oauth-postmessage-code-theft-sso-bind-xxe.md) | verified | high | 2026-11-06 |
| [OAuth 缺失 state + 账号绑定 CSRF：举报文章诱导管理员绑定攻击者 OAuth 账号接管后台](web-generic-oauth-missing-state-account-link-csrf-takeover.md) | verified | high | 2026-11-06 |
| [OAuth 邮箱域名白名单只做前缀匹配未锚定结尾：注册白名单域当父级的自控子域邮箱（user@trusted.example.attacker.test）绕过域名限制](web-generic-oauth-email-domain-whitelist-prefix-match-attacker-parent-domain.md) | verified | medium | 2026-12-19 |
| [OAuth 隐式流程 access_token 窃取：redirect_uri 路径穿越 + /post/next 开放重定向 + JS 把 fragment token 外带](web-generic-oauth-token-theft-open-redirect-fragment.md) | verified | high | 2026-11-08 |
| [OAuth 隐式流程客户端 /authenticate 信任请求体 email：用自己的 token 改 email 即可登录他人账户](web-generic-oauth-implicit-flow-authenticate-email-trust.md) | verified | high | 2026-11-08 |
| [OAuth2 授权回调 state 缺失/未校验：攻击者用自己账号授权拿到 code，删去 state 后把回调链接发给受害者，受害者被登录进攻击者账号（登录 CSRF）](web-generic-oauth-state-missing-login-csrf-attacker-account.md) | verified | medium | 2026-12-21 |
| [OpenID 动态客户端注册 logo_uri 服务端拉取 SSRF：注册任意 logo_uri 后 /client/<id>/logo 读取云元数据凭证](web-generic-oauth-dynamic-client-registration-logo-uri-ssrf.md) | verified | high | 2026-11-08 |
| [Sign in with Apple 授权端点信任客户端 email：为任意邮箱签发有效 id_token 接管第三方账号](web-generic-oauth-apple-signin-authorize-email-arbitrary-id-token.md) | verified | high | 2026-11-20 |
| [Spotify 客户端内置 *.spotilocal.com 通配符证书私钥（所有用户同一份）：任意用户可冒充该域 TLS 身份，再经 DNS 劫持把 spotilocal.com 指到攻击者，即可解密读走带 OAuth token 的本地控制请求 → 账号接管](web-generic-oauth-spotify-spotilocal-shared-wildcard-cert-private-key-dns-hijack-token.md) | verified | medium | 2026-12-18 |
| [Spring OAuth redirect_uri 白名单 %ff@ 解析歧义绕过：Host 头对齐后劫持授权码登录管理员](web-generic-oauth-redirect-uri-percent-ff-userinfo-host-bypass.md) | verified | high | 2026-11-16 |
| [移动端隐式 SSO 只信任返回的 uid：篡改响应即登录任意绑定账号](web-generic-oauth-mobile-implicit-sso-uid-trust-takeover.md) | verified | high | 2026-11-18 |
| [第三方登录绑定链接可转发：绑定页伪装成登录页诱导受害者输入账号，攻击者第三方身份被绑定后反向接管](web-generic-oauth-bind-link-phishing-account-takeover.md) | verified | high | 2026-12-14 |
| [第三方登录跳转参数写入返回页 script 块：闭合引号注入或 javascript://%0a 伪协议在登录域触发反射型 XSS](web-generic-oauth-login-callbackurl-script-context-xss.md) | verified | high | 2026-12-14 |
| [组合链：登录 CSRF 把受害者登进攻击者账号触发仅登录后可用的 DOM-XSS，window.open 绕过 top!=self 打开 OAuth 弹窗，同源读 location.href 窃取 fragment 中的登录 token 接管账号](web-generic-oauth-login-csrf-dom-xss-fragment-token-ato.md) | verified | high | 2026-12-19 |
| [邮箱核验接口 domain 参数可控触发 SSRF：攻击者服务器自造校验 JSON 并把 sign 设为布尔 true，弱类型比较 sign(hash)==true 绕过验签认证为管理员](web-generic-oauth-email-verify-domain-param-ssrf-self-signed-response-sign-bool-bypass.md) | verified | medium | 2026-12-19 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
