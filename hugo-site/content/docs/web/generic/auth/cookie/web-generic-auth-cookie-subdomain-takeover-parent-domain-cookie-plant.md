---
id: web-generic-auth-cookie-subdomain-takeover-parent-domain-cookie-plant
title: 子域接管后为父域设 Cookie（Domain=父域）：种下已知会话 Cookie，配合会话固定并利用同名 Cookie 按 age 排序顶置 HttpOnly 会话
type: scenario
domain: web
path: web/generic/auth/cookie
technique: subdomain-takeover-parent-domain-cookie-plant-session-fixation
tags:
- subdomain-takeover
- cookie
- cookie-scope
- session-fixation
- cookie-tossing
- httponly
- auth
- web
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1436
  verified_at: '2026-12-20T19:20:16+08:00'
  notes: 已对照原文与图 09 核对：子域可为父域设 Cookie（截图示例 output.jsbin.com 写 Domain=".jsbin.com"、HostOnly:false）、会话固定 + HttpOnly 不限制写入 + 同名 Cookie 按 age 排序顶置新 Cookie 的推理与原文一致；原文无主站被会话固定利用的实测记录，卡内已注明 PoC 为最小结构示意；dedup_review 与同原语（子域写父域 Cookie）的 CSRF token 覆盖卡、Self-XSS 放大卡 sink 不同，--force 成立（未实测）
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-subdomain-takeover-parent-domain-cookie-plant/
draft: false
kb_aliases:
- 子域向父域种 Cookie
- 父域 Cookie 作用域
- subdomain cookie scope
- cookie tossing
- Cookie 顶置会话固定
- Domain Cookie 覆盖
- 跨子域 Cookie 写入
---

## 一句话结论

被接管的子域（`subdomain.example.com`）页面可以执行 JS，而子域能为父域 `example.com` 设置 `Domain=.example.com` 的 Cookie（原文截图示例：`output.jsbin.com` 可以为 `jsbin.com` 写 Cookie）。若主站存在会话固定问题且会话 Cookie 是 HttpOnly，攻击者仍可预先种下自己已知的会话 Cookie；当用户重启浏览器、主站生成新 Cookie 时，恶意 Cookie 会因 Cookie 按 age（创建时间）排序而被优先发送，把新 Cookie「顶下去」，从而可能劫持主站会话。

## 原理

- **Cookie 的 Domain 作用域**：主机可以为自身或其父域设置 Cookie（受 Public Suffix List 限制，不能为公共后缀设置）。因此 `subdomain.example.com` 的页面执行 `document.cookie = "name=value; domain=.example.com; path=/"` 后，该 Cookie 会随 `example.com` 及其所有子域的请求发送。
- **为什么接管子域就够**：父域 Cookie 常承载主站会话标识（PHPSESSID、remember-me 等）。子域被接管后，攻击者获得在父域作用域写入 Cookie 的能力——主站自身再怎么设置 Cookie，也阻止不了子域写同名 Cookie。
- **HttpOnly 不是防线**：HttpOnly 只禁止 JS 通过 `document.cookie` 读取该 Cookie，不禁止（同一父域下的）页面写入同名 Cookie；攻击者不需要读原 Cookie，只需种下自己的值。
- **Cookie 排序（age）**：同 name/domain/path 的多个 Cookie，浏览器按创建时间（较早的在前）发送（路径更长者优先）；服务端若取第一个，攻击者较早种下的 Cookie 会排在主站新生成的 Cookie 之前被发送——这就是原文所说「恶意 Cookie 会把新生成的 Cookie 顶下去」。
- **会话固定（session fixation）**：若主站接受客户端提供的会话标识且登录后不轮换（或对已存在的会话直接沿用），攻击者先种一个自己已知的会话 ID，受害者随后登录，该会话变为已认证会话，攻击者即可凭已知 ID 访问受害者账号。
- **原文截图**：在 `output.jsbin.com` 的页面上，DevTools 显示可写入 `Domain: ".jsbin.com"` 的 Cookie（`HostOnly: false`）——即子域页面可为父域设 Cookie。

## 触发条件

- 攻击者控制目标的任一子域（子域接管、子域 XSS 等）。
- 主站会话 Cookie 可被父域/兄弟子域覆盖（未用 host-only 或 `__Host-` 前缀等保护；主站接受 Domain 作用域的同名 Cookie）。
- 主站存在会话固定（登录后不轮换会话 ID、接受客户端自选会话 ID、或多个同名 Cookie 时取第一个）。
- 受害者使用浏览器访问攻击者控制的子域页面，随后访问主站并登录（或按原文场景：重启浏览器后主站重新下发 Cookie）。
- 浏览器遵循标准 Cookie 排序与 Public Suffix List 规则。

## 利用步骤

1. 接管子域并在其上托管页面（见 [[web-generic-subdomain-takeover-dangling-dns-saas-custom-domain-claim]]）。
2. 在页面 JS 中写入父域作用域的 Cookie，例如 `document.cookie = "session=ATTACKER_KNOWN; domain=.example.com; path=/; Secure; SameSite=Lax"`（按目标真实 Cookie 名/路径调整；可逐个尝试常见会话名）。
3. 诱导受害者访问该子域页面（同域链接可信度高），Cookie 被写入其浏览器对 `example.com` 的作用域。
4. 受害者登录主站：若主站会话固定，服务器沿用攻击者种下的会话 ID，登录后该 ID 变为已认证会话 → 攻击者用同一 Cookie 访问主站，接管会话。
5. 若主站登录时会生成新的会话 Cookie：攻击者种下的 Cookie 因创建时间更早，在浏览器发送的同名 Cookie 中排在前面（原文：用户重启浏览器后新生成的 Cookie 会被恶意 Cookie 顶下去），在服务端取第一个同名 Cookie 的实现下仍生效；不同框架解析有差异，需实测。
6. 取证：展示 Cookie 属性（Domain、HostOnly: false）、携带该 Cookie 的请求/响应、登录后会话复用的证据。

## PoC

```js
// 在被接管的子域页面（如 https://subdomain.example.com/x.html）执行
document.cookie = "session=ATTACKER_KNOWN_SID; Domain=.example.com; Path=/; Secure; SameSite=Lax";
// 生效后浏览器对 *.example.com 的请求都会带上 session=ATTACKER_KNOWN_SID
```

说明：原文截图展示 `output.jsbin.com` 可为 `jsbin.com` 写 Cookie（`Domain: ".jsbin.com"`、`HostOnly: false`），并以文字给出会话固定 + HttpOnly + Cookie 按 age 排序的推理；原文未给出主站被会话固定利用的完整实测记录，PoC 为最小结构示意。Cookie 名/路径/属性需按目标实际调整（现代浏览器对 Secure/SameSite 有约束）。

## 变体与关联

- 同原语（子域写父域 Cookie）用于 CSRF token 覆盖：[[web-generic-csrf-shared-parent-domain-cookie-tossing-tornado-query-xsrf]]
- 子域 XSS 写 domain Cookie 放大 Self-XSS：[[web-generic-xss-cookie-self-xss-subdomain-domain-cookie-escalation]]
- 同名不同 path 的 Cookie 混淆：[[web-generic-auth-cookie-path-scoped-same-name-session-confusion]]
- PHP 会话固定（Cookie 预置）：[[web-generic-auth-php-session-fixation-cookie-plant]]
- 核心接管手法：[[web-generic-subdomain-takeover-dangling-dns-saas-custom-domain-claim]]
- 边界：`__Host-` 前缀 Cookie（要求 Secure、Path=/、无 Domain，且只能由该主机设置）可阻止兄弟子域写同名 Cookie；主站登录后强制轮换会话 ID 时会话固定不成立；Public Suffix List 上的域名不允许设置父域 Cookie；不同服务端框架对同名 Cookie 的取值顺序不一致，需实测。

## 检测与防御

- 会话 Cookie 使用 `__Host-` 前缀或 host-only（不设 Domain），避免被子域覆盖；主站登录成功强制轮换会话 ID。
- 服务端不要在多个同名 Cookie 中盲目取第一个；对会话 Cookie 做签名（HMAC），拒绝未经服务器签发的 ID。
- 治理悬空子域（资产清单、DNS 清理、监控），从源头消除子域接管；把不可信子域隔离到不共享父域 Cookie 的独立注册域。
- 检测信号：登录前浏览器已存在同名的会话 Cookie（非服务端下发）；请求出现两个同名 session Cookie；会话 ID 与服务器签发记录不符。
- 监控：对子域的 DNS/内容监控；Cookie 安全审计（Domain/HostOnly/前缀/过期时间）。
