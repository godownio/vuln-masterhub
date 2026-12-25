---
id: web-generic-oauth-login-callbackurl-script-context-xss
title: 第三方登录跳转参数写入返回页 script 块：闭合引号注入或 javascript://%0a 伪协议在登录域触发反射型 XSS
type: scenario
domain: web
path: web/generic/oauth
technique: oauth-callbackurl-script-context-xss
tags:
- web
- oauth
- xss
- reflected-xss
- script-context
- javascript-uri
- sso
- login-domain
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1206
  verified_at: '2026-12-14T02:37:12+08:00'
  notes: 已对照原文与11张截图核对：u/callbackUrl 写入返回页 script、javascript://%0a 伪协议、clearSsoUrls ticket 与 Referer 泄露 code 的论述与图01-05一致。
url: /docs/web/generic/oauth/web-generic-oauth-login-callbackurl-script-context-xss/
draft: false
kb_aliases:
- 登录跳转参数 XSS
- callbackUrl script 注入
- javascript://%0aalert
- passport 域 XSS
- 第三方登录 js 跳转 XSS
---

## 一句话结论

很多厂商的第三方登录流程用 `u`/`callbackUrl` 参数记录"认证成功后跳回哪里"，并把该参数原样写进返回页的 `<script>` 块（`var callbackUrl = "..."`）再 `window.location.href = callbackUrl`；引号未转义时可直接闭合注入 JS，引号被转义时仍可用 `javascript://%0aalert(1)` 伪协议在跳转时触发 XSS。由于 XSS 落在 passport/登录域，而该页面同时含有 SSO ticket 与跨域 set-cookie 的 `clearSsoUrls` 数组，读取 ticket 即可劫持账号。

## 原理

- **可控点位置**：登录流程一般先从业务链接跳第三方（`passport.aaa.com/login?type=QQ&u=https://www.aaa.com/xxx`），第三方回调后 `passport` 域 set-cookie（主会话 cookie 多为 HttpOnly），随后返回一个 HTML 页面，内含 `var callbackUrl = "<u 参数>";` 与 `window.location.href = callbackUrl` 的跳转脚本。`u` 参数被直接拼进 script 字符串。
- **script 上下文注入**：若只做 HTML 实体转义而没有按 JS 字符串转义 `\`、`/`、`'`、`"`，攻击者可用 `";alert(1);//`、Unicode 转义等闭合字符串执行任意 JS。即使引号被正确转义无法跳出字符串，`window.location.href` 的赋值仍会接受 `javascript:` 伪协议：`javascript://%0aalert(1)`（`//` 后换行使整行成为注释，换行后执行 payload），跳转时触发 XSS。
- **登录域 XSS 的高价值**：HttpOnly 保护的是主 cookie，但登录回调页的 JS 里通常还带着 SSO 票据——`clearSsoUrls` 数组包含带 `ticket=...` 的跨子域 set-cookie URL，页面用 `new Image().src = url` 逐个子域设置登录态。XSS 读出 ticket 后，攻击者可在自己浏览器请求这些 URL，把受害者登录态复制到自己域下，实现账号劫持；页面本身也在受信任的 passport 域，可用于钓鱼/绕过同源限制。
- **前提**：返回页以 HTML/JS 渲染且 `u` 参数未做 JS 字符串转义或协议白名单；受害者点击构造的登录链接并完成第三方授权。

## 触发条件

- 第三方登录入口存在可回跳参数（`u`、`callbackUrl`、`redirect` 等），且被写入返回页 script 字符串；
- 输出点未按 JS 字符串上下文转义（或只做了 HTML 实体转义），也未限制协议为 http/https；
- 受害者完成第三方登录（或攻击者用 `javascript:` 伪协议构造无需登录即可触发的入口）。

## 利用步骤

1. 抓取登录入口链接，确认回跳参数名与最终返回页源码中的输出位置（`var callbackUrl = "..."`）。
2. 尝试闭合：`u=";alert(document.domain);//`；若被转义，改试 `u=javascript://%0aalert(1)`。
3. 触发：受害者访问构造链接并完成第三方授权（伪协议形态可直接访问返回页）。
4. 在 JS 中读取页面内 `clearSsoUrls`/`ticket`，请求 `ac-set-img-sso-cookie?ticket=...` 完成跨子域登录态复制，接管账号。

## PoC

```
正常回跳参数：
https://passport.aaa.com/login?type=QQ&u=https://www.aaa.com/xianzhitest

返回页（可控点在 script 内）：
<script type="text/javascript">
    var callbackUrl = "https://www.aaa.com/xianzhitest";
    window.location.href = callbackUrl;
</script>

伪协议 payload（引号被转义时）：
u=javascript://%0aalert(1)
→ var callbackUrl="javascript://%0aalert(1)"; window.location.href=callbackUrl;
```

## 变体与关联

- 变体一：输出点若在 HTML 属性（如 `<a href="...">`），用 `javascript:` 伪协议同样触发；若在标签体内则用 HTML 实体/标签注入。
- 变体二：回跳参数被用于 302 时属于开放重定向，可组合 OAuth code 泄露（见开放重定向与 redirect_uri 类卡）；本卡针对"js 跳转 + script 上下文"的 XSS。
- 关联：与 `web-generic-xss-hpp-duplicate-callback-param-script-reflection`（HPP 绕过校验后反射进 script）同属 script 字符串上下文注入，本卡入口是第三方登录回跳参数。

## 检测与防御

- 输出点在 script 字符串内时按 JS 字符串转义 `\`、`/`、`'`、`"`、换行，并对回跳 URL 做协议白名单（仅 http/https）；
- 优先改用 302 跳转（注意 CRLF 注入），不在页面里内联 `window.location.href`；
- 登录域部署 CSP（禁止 inline script/unsafe-eval）、主 cookie 与 SSO 票据分离（票据绑定一次性、限域）；
- 测试时重点看 5 类回跳实现：js 跳转、meta refresh、302、表单 POST、`location.replace`。
