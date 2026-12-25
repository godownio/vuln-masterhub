---
id: web-generic-auth-cookie-customer-service-adminid-uid-issuance
title: 在线客服平台按请求参数 adminid/uid 签发身份 Cookie：自注册后遍历参数接管坐席账号
type: scenario
domain: web
path: web/generic/auth/cookie
technique: customer-service-adminid-uid-cookie-issuance
tags:
- web
- auth
- cookie
- identity-forgery
- idor
- saas
- customer-service
cve: []
severity: high
confidence: low
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V876
  verified_at: '2026-11-16T21:06:11+08:00'
  notes: 已对照原文及32图核对：adminid配合uid遍历SetCookie越权+中文账号弱口令12356（Intruder约465次,长度876）进入客服后台,读取话术库与受害人聊天。按原图修正：请求为GET a=login&id=107&adminid=74，Cookie实为wc_l_adminid/wc_l_user_id=95/wc_l_user_name/wc_l_user_avatar（原卡误写cid与wc_*）。原文仅一句话描述遍历细节，机制为推断，low合理；dedup无同链候选
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-customer-service-adminid-uid-issuance/
draft: false
kb_aliases:
- 客服系统 adminid 越权
- wc_l_adminid 遍历
- SetCookie 遍历越权
- 在线客服身份 Cookie 伪造
- 客服账号接管
---

## 一句话结论

某第三方在线客服平台的登录/身份绑定接口按请求中的 `adminid`（配合 `uid`）生成并回写身份 Cookie（`wc_l_adminid`、`wc_l_user_id`、`wc_l_user_name` 等），未与已认证账号绑定；攻击者自注册普通账号后遍历这两个参数即可取得其他坐席的身份 Cookie（或账号信息），再配合弱口令爆破登录客服后台，读取整个诈骗话术与受害人聊天记录。

## 原理

- 该客服 SaaS 的身份不依赖签名会话，而是用一组明文 Cookie 表示：`wc_l_adminid`（坐席 ID）、`wc_l_user_id`、`wc_l_user_name`、`wc_l_user_avatar` 等。登录/绑定请求携带 `id`（企业 ID）、`adminid`、`uid` 参数，服务端据此生成这些 Cookie 并在 302 响应中 `Set-Cookie` 回写。
- 缺陷在于签发身份 Cookie 时没有校验请求者与该 `adminid`/`uid` 的绑定关系（未要求该坐席的口令或服务端会话），参数完全客户端可控。凡是知道或可枚举 ID 的攻击者，都能让服务端为任意坐席签发身份 Cookie。
- 原文路径：先尝试直接从登录页爆破客服账号失败（页面提示「账号存在or密码错误」，无法确认账号）；随后在同一平台自助注册普通账号，借注册后的会话访问登录/绑定接口，遍历 `adminid` 与 `uid` 得到目标坐席的账号信息与身份 Cookie，再对该中文账号做弱口令爆破（Intruder 约 465 次，口令 `12356` 返回长度 876 且提示「登录成功」），最终登录客服后台。
- 之后该会话可看到当前会话列表、完整诈骗话术库与受害人聊天记录（含受害人 IP、合同与证件资料），说明身份 Cookie 就是后台权限的唯一凭据。
- 注意：原文未给出遍历时完整的参数组合、响应差异判据与失败样例，机制细节按文字描述与单张抓包截图（请求含 `id=107&adminid=74`，响应回写 `wc_l_adminid=74`、`wc_l_user_id=95` 等）推断，confidence 标 low。

## 触发条件

- 在线客服 SaaS 的登录/绑定/切换接口接受客户端提交的 `adminid`、`uid`（或类似坐席 ID）并据此签发身份 Cookie。
- 接口不校验请求者与该坐席的绑定（无口令、无服务端会话校验或校验可绕过）。
- 平台允许自助注册，能先获得一个可用会话。
- 目标坐席账号可枚举（ID 连续）或已知；口令为弱口令时可直接登录后台。

## 利用步骤

1. 定位客服平台登录/绑定接口（如 `/index.php?m=Kefu&c=...&a=login`），记录请求参数 `id`、`adminid`、`uid` 与响应 `Set-Cookie`。
2. 自助注册普通账号，取得可用会话；观察自己账号对应的 `adminid`/`uid` 取值规律。
3. 遍历 `adminid`（配合 `uid`）提交，检查响应 `Set-Cookie` 中 `wc_l_adminid`、`wc_l_user_id`、`wc_l_user_name` 是否随之变化；拿到目标坐席的身份 Cookie。
4. 用该 Cookie 访问客服后台，确认能否查看会话/话术；若被口令拦截，则对该坐席账号做弱口令爆破。
5. 登录后读取会话列表与聊天记录，评估数据范围。

## PoC

```http
GET /index.php?m=Kefu&c=<controller>&a=login&id=107&adminid=74 HTTP/1.1
Host: <客服平台域名>
Cookie: PHPSESSID=<自注册账号会话>
```

```http
HTTP/1.1 302 Found
Set-Cookie: wc_l_user_name=<坐席名>; expires=...; Max-Age=86400; path=/
Set-Cookie: wc_l_user_id=95; expires=...; Max-Age=86400; path=/
Set-Cookie: wc_l_user_avatar=<头像路径>; expires=...; Max-Age=86400; path=/
Set-Cookie: wc_l_adminid=74; expires=...; Max-Age=86400; path=/
Location: /index.php?m=Kefu&c=tm&a=index3
```

遍历 `adminid`（如 1..N）与 `uid`，观察 `Set-Cookie` 中的坐席身份是否切换；成功后用对应 Cookie 直接请求后台首页。说明：参数名与 Cookie 名来自原文截图，完整遍历脚本原文未给出，未复跑。

## 变体与关联

- **弱口令兜底**：身份 Cookie 拿不到或后台仍要求口令时，对已确认存在的坐席账号做小字典爆破（注意平台可能有锁定策略）。
- **同根因**：会话/身份按请求参数签发而不绑定认证主体，见 [[web-generic-auth-redirect-username-session-issuance]]（`username` 参数直接签发 Session）与 [[web-generic-auth-cookie-login-response-splice-username-cookie]]（明文 `cookieUsername` 身份 Cookie）。
- **横向链**：进入客服后台后可结合聊天窗口的 WebSocket 存储型 XSS 窃取其他坐席 Cookie（见 [[web-generic-websocket-message-tamper-xss-sqli]]）。
- **边界**：平台升级为签名会话、Cookie 加密或签发前校验服务端会话时失效；`adminid`/`uid` 非连续或不可枚举时成本升高。

## 检测与防御

- **检测**：同一账号会话在短时间内请求大量不同 `adminid`/`uid`；同一 IP 出现多个坐席 Cookie 的签发；客服平台注册量与身份切换频率异常。
- **防御**：身份 Cookie 必须由服务端会话绑定（签发前校验已认证主体），禁止由请求参数决定身份；Cookie 加签名/加密并设置 HttpOnly；自助注册加风控，坐席口令强制复杂度与登录失败锁定。
