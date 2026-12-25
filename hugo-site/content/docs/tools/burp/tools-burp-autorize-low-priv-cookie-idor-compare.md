---
id: tools-burp-autorize-low-priv-cookie-idor-compare
title: Autorize 双账号越权检测：把高权请求的认证头替换为低权账号重放，按状态码与响应长度对比判定
type: scenario
domain: tools
path: tools/burp
technique: burp-autorize-two-account-authz-compare
tags:
- burp
- extension
- autorize
- authz
- idor
- replay
- pentest
cve: []
severity: info
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V906
  verified_at: '2026-11-17T14:08:16+08:00'
  notes: 已对照原文0x5.5与图27-30核对：低权hackboy cookie/头填入Autorize Temporary headers、开启Check unauthenticated/Ignore 304/204、Interception Filters(Scope items only/按方法过滤)、三列Orig/Modif/Unauth状态与长度对比(图30 Enforced!绿/Unauth橙色)、原文示例结论为无越权；配置项与判读描述一致；与Auth Analyzer跨站魔改卡不同工具与流程；未验证点：原文以打码站点演示且未给出真实越权命中样例，属工具卡非利用链
url: /docs/tools/burp/tools-burp-autorize-low-priv-cookie-idor-compare/
draft: false
kb_aliases:
- Autorize 越权检测
- Burp 双账号越权
- 低权 Cookie 重放
- 越权自动化对比
- IDOR Autorize
---

## 一句话结论

用 Burp 的 Autorize 插件填入低权账号的 Cookie/鉴权头，然后以高权账号浏览站点：插件会对每条流经流量用低权凭据自动重放，并把「原始响应 / 替换后响应 / 未认证响应」的状态码与长度并排展示；替换后仍返回同类成功响应即提示越权（Bypassed），显示拦截（Enforced）或明显变短/401 则说明有校验。

## 原理

- 越权（水平/垂直 IDOR）的判定本质是：同一请求换用无权账号的凭据重放，若服务端仍返回与高权账号相同的结果，说明缺少对象级/功能级授权校验。
- Autorize 在 Burp 内注册监听器：对每个经过 Proxy/Repeater 的请求，按配置的「临时头/低权 Cookie」替换原始认证头后重发；同时可选发一次去掉认证头的请求作为未认证基线。
- 结果界面用三列对比：原始响应（Orig. Len）、替换低权凭据后（Modif. Len）、未认证（Unauth. Len），并给出 Authz. Status（Enforced/Bypassed）。长度相同或状态码同为 200 且内容正常，通常意味着低权账号也能访问。
- 关键配置：`Intercept requests from Repeater`、`Check unauthenticated`、`Ignore 304/204 status code responses`、`Prevent 304 Not Modified status code`，以及 Interception Filters（按 scope/URL 包含/排除、HTTP 方法如 PUT、忽略 spider/proxy/target 请求）减少无关流量与误报。
- 该插件只做重放与对比，不自动判断业务语义；对删除/支付等有副作用的方法要谨慎，用只读接口或不改变状态的参数测试。

## 触发条件

- 同一系统有两个不同权限的账号（低权用于替换，高权用于浏览）。
- 鉴权基于 Cookie 或自定义头（如 X-Token），Autorize 可配置替换。
- 接口存在按对象 ID/功能路径的访问控制，允许用重放对比判定。
- 目标允许重复请求且测试在授权范围内（避免对有副作用的接口重放）。

## 利用步骤

1. 用低权账号登录，抓取其 Cookie（以及 X-Token 等鉴权头），填入 Autorize 的 Temporary headers 并勾选启用。
2. 配置拦截过滤器：只处理目标 scope，排除静态资源、支付/删除等高危方法或路径。
3. 勾选 Check unauthenticated、Ignore 304/204 等选项，开启 Autorize。
4. 用高权账号浏览待测功能，触发请求流入 Proxy。
5. 查看 Autorize 表格：对比 Orig./Modif./Unauth. 的长度与状态；Modified 与 Original 一致且非登录跳转即为疑似越权，点开对比三个请求的响应体确认。
6. 手工复测确认后记录请求与证据；对疑似点继续换其他对象 ID 验证。

## PoC

```text
# Autorize 配置（Burp 插件面板）
Temporary headers:
Cookie: <低权账号完整 Cookie>; X-Token: <低权 token>
[x] Check unauthenticated
[x] Ignore 304/204 status code responses
Interception Filters:
  Type: Scope items only
  Ignore HTTP methods: POST, DELETE, PUT   # 只读测试时
```

```text
# 结果判读
Orig. Len 21031 / Modif. Len 0 / Unauth. Len 0  -> 低权访问被拒，Enforced
Orig. Len 213   / Modif. Len 38 / Unauth. Len 38 -> 返回统一错误，疑似 Enforced
Orig. Len == Modif. Len 且内容一致            -> 疑似 Bypassed，人工复核
```

## 变体与关联

- 变体：用 Auth Analyzer/Authz 插件做同类替换重放；自定义脚本按对象 ID 批量遍历。
- 关联：Burp Auth Analyzer 跨站越权魔改卡解决多站点部署下的 Host 替换问题；本卡是 Autorize 常规单站双账号用法。
- 边界：动态 CSRF/一次性 token 需配合宏/Session Handling；前端缓存 304 会造成误报；有副作用接口重放可能破坏数据；只能发现「替换后仍成功」的越权，不能发现需多步状态的逻辑漏洞。

## 检测与防御

- 检测：同一账号/IP 短时间对不同对象 ID 的大量重放；服务端授权日志出现低权账号访问高权对象。
- 防御：服务端对每个请求做对象级授权校验（不要只在前端/菜单隐藏）；统一未授权响应；对敏感操作加二次校验与审计。
