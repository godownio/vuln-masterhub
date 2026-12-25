---
id: web-generic-oauth-redirect-uri-prefix-userinfo-two-step-host-bypass
title: OAuth 回跳地址白名单绕过致授权码泄露与账号劫持：前缀白名单下的 userinfo@/形似域，及两步 host 提取与浏览器解析不一致
type: scenario
domain: web
path: web/generic/oauth
technique: oauth-redirect-uri-prefix-whitelist-browser-parser-mismatch
tags:
- oauth
- redirect-uri
- whitelist
- url-parser
- userinfo
- lookalike-domain
- backurl
- authorization-code
- account-takeover
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1274
  verified_at: '2026-12-14T21:30:04+08:00'
  notes: 已对照原文及 4 张图核对：前缀白名单下 project1:aa@attacker（userinfo）与 project1.attacker.com（形似域）两种绕过、第二步校验按 // 与 / 截断提取 host（https://project2/ -> project2）、后缀不可用而任意 scheme//project2/ 可通过、最终 BACKURL=a:b@attacker%2f%2fvictim%2f 浏览器落地 attacker、攻击者收到 code 并换取 LOGIN_TOKEN 的链条与截图一致。原文为私有项目、URL 二次编辑，PoC 为结构示意已标注。未标注受影响版本、无 CVE。标题/正文无比赛名，无 sources 字段，路径合法。
url: /docs/web/generic/oauth/web-generic-oauth-redirect-uri-prefix-userinfo-two-step-host-bypass/
draft: false
kb_aliases:
- OAuth 前缀白名单绕过
- BACKURL 回跳绕过
- userinfo@ 回跳绕过
- 两步 host 提取绕过
- OAuth code 泄露账号劫持
---

## 一句话结论

当 OAuth 授权/登录回跳地址只做"前缀白名单"匹配，或先发一次请求按 `//`、`/` 截断提取 host 做两步校验、且不拒绝 userinfo（`@`）/任意 scheme/形似域名时，校验器看到的 host 是白名单域，浏览器实际跳转的却是攻击者域——授权 code 被送到攻击者服务器，重放 code 换取登录态即完成账号劫持。

## 原理

- **前缀白名单 + userinfo**：校验只判断 `redirect_uri` 是否以 `https://project1` 开头。`https://project1:aa@attacker` 中 `project1:aa` 是 userinfo（用户名:密码）、真正的 host 是 `attacker`，前缀检查通过而浏览器访问攻击者域；`project1.attacker.com` 同样以白名单域字符串开头（形似子域），也通过前缀检查。
- **两步 host 提取**：另一个项目在打开登录页时先向服务端发校验请求，body 形如 `{"url":"project2"}`——即把回跳 URL 先提取成类似 host 的字符串再判断。提取逻辑是从左到右找第一个 `//` 截断、再找第一个 `/` 截断，`https://project2/` 被提取为 `project2`。
- **只能从前缀构造**：测试发现 `project2` 后除 `/` 外的任何内容都被判非法（`project2?a=1`、`project2:aa@url`、`project2@url` 均失败），后缀方向不可用；但应用除 WAF 外没有协议检测，`a://project2/`、`//project2/` 都能通过校验。
- **解析差异**：校验端是字符串截断，浏览器按 WHATWG URL 解析。构造 `a:b@attacker_url//project2/` 形态：校验端按 `//` 截断后仍取到 `project2`（合法）；浏览器侧 `@` 前内容作为 userinfo/scheme 被忽略、`//project2/` 落在路径部分，实际导航到 `attacker_url`，授权 code 随之泄露。
- **为什么能接管账号**：OAuth code 是 bearer 授权凭证，谁收到回跳谁就能在合法回调地址兑换出 login_token/会话；整个链只需要受害者已登录 IdP 并打开攻击者构造的授权 URL，无需密码。

## 触发条件

- 回跳地址校验为前缀/子串匹配，或"两步提取 host"的字符串截断，未与注册值严格相等比较；
- 校验不拒绝 userinfo（`@`）、非 http(s) scheme、形似域名或多层 `//`；
- 受害者处于 IdP 登录态并会打开攻击者构造的授权/登录 URL；
- 授权码兑换不绑定发起授权的浏览器会话（无 PKCE/state 绑定），允许攻击者重放 code。

## 利用步骤

1. 走一遍正常授权流程，抓取 `redirect_uri`/`BACKURL` 参数与注册回调值。
2. 先试前缀白名单绕过：`https://victim:aa@attacker`、`https://victim.attacker.com`。
3. 若出现"打开页面时先发校验请求"的两步逻辑，观察校验请求体里 host 的提取结果（如 `https://project2/` → `project2`），并测试 `project2?x`、`project2:aa@url` 等后缀是否非法，确认只能从前缀构造。
4. 测试任意 scheme 是否放行：`a://project2/`、`//project2/`；再构造 `a:b@attacker//project2/` 形态，使校验提取到 `project2` 而浏览器落到 attacker。
5. 把授权 URL 投递给已登录受害者；在攻击者服务器接收带 `code` 的回跳请求。
6. 在合法回调地址重放 code，换取 `login_token`/会话，登录受害者账号。

## PoC

```text
# 前缀白名单 + userinfo
GET /oauth/authorize?client_id=x&response_type=code&redirect_uri=https%3A%2F%2Fvictim%3Aaa%40attacker.example
# 形似域（前缀仍为 https://victim）
redirect_uri=https%3A%2F%2Fvictim.attacker.example

# 两步 host 提取 + 任意协议
GET /uc/Login.html?THREETYPE=2&BACKURL=a:b@attacker.example%2f%2fvictim%2f
# 校验请求体（服务端提取结果）: {"url":"victim"}  → 通过
# 浏览器最终落地 attacker.example，携带 ?code=...

# 攻击者收到 code 后在合法回调重放
GET /callback?code=<CODE>   (Host: 注册回调主机)
→ Set-Cookie / login_token
```

说明：原文为两个私有项目、URL 已二次编辑，PoC 按原文 payload 结构重写，未复测；`a:b@attacker//victim/` 的最终落地依赖目标应用的跳转拼接方式，原文以浏览器实际跳转到 attacker 为准。

## 变体与关联

- 变体：`%ff@` 等非法百分号编码造成的解析歧义（见关联卡）；子域放行、路径穿越到代理页、开放重定向中转等 redirect_uri 利用形态。
- 关联：[[web-generic-oauth-redirect-uri-percent-ff-userinfo-host-bypass]]（Spring OAuth `%ff@` 解析歧义，同属 userinfo 家族但触发机制不同）、[[web-generic-oauth-arbitrary-redirect-uri-code-theft]]（完全无校验的基础链）、[[web-generic-open-redirect-url-parser-confusion-bypass]]（`@`/反斜杠/编码分隔符等解析歧义通用卡）、[[web-generic-oauth-missing-state-account-link-csrf-takeover]]（OAuth 缺 state 的 CSRF 接管）。
- 边界：校验与注册值严格相等、解析后按 WHATWG 再比对并拒绝 userinfo/非法编码时失效；PKCE 或 state 把 code 绑定到发起会话可阻止重放；code 一次性且短时效时窗口有限。

## 检测与防御

- 检测：authorize/登录请求中的 `redirect_uri`/`BACKURL` 出现 `@`、非 http(s) scheme、形似域名、多层 `//` 或编码分隔符；同一 code 在短时间内被不同 IP/会话兑换；攻击者域收到带 code 的回跳请求。
- 防御：redirect_uri 与注册值做严格字符串相等比较（或按 WHATWG 解析后逐段比对，并拒绝 userinfo、非法编码与非常规 scheme）；只允许 https 与固定 host；授权码兑换绑定 PKCE/state 与发起会话；code 一次性、短时效。
