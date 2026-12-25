---
id: web-generic-auth-captcha-hpp-verify-url-inject-test-secret-bypass
title: 人机验证（CAPTCHA）服务端校验的 HTTP 参数污染绕过：应用字符串拼接 response 与 secret，在 response 注入服务公开的测试 secret（恒通过密钥），校验 API 取首个同名参数即判 success
type: scenario
domain: web
path: web/generic/auth
technique: captcha-server-verify-url-hpp-inject-test-secret
tags:
- captcha
- captcha-bypass
- hpp
- http-parameter-pollution
- auth-bypass
- parameter-injection
- server-side-request
- web
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1458
  verified_at: '2026-12-21T06:10:24+08:00'
  notes: 已对照原文及唯一截图（图像选题验证码界面）核对：应用用字符串拼接构造校验 URL（response 在前 secret 在后）→ 攻击者 response 内 %26secret%3d 注入公开恒通过测试 secret → 校验 API 取首个同名参数判 success；sink 原理、测试密钥对、约 3% 可利用比例估算、上游改为重复参数报错即修复均与原文一致；卡内无关厂商/商业产品名（以第三方验证码服务泛称，siteverify 仅作通用端点名）。
url: /docs/web/generic/auth/web-generic-auth-captcha-hpp-verify-url-inject-test-secret-bypass/
draft: false
kb_aliases:
- HTTP参数污染绕过验证码校验
- HPP 绕过人机验证
- 验证码校验接口 参数注入 secret
- 服务端校验 URL 拼接 参数污染
- 注入测试密钥 绕过 CAPTCHA
- captcha 校验接口参数污染
- 注入 &secret= 绕过验证码
---

## 一句话结论

人机验证（CAPTCHA）的第三方服务端校验若由 Web 应用用字符串拼接构造校验 API 的 URL（`…?response=<用户提交的答题值>&secret=<应用 secret>`）且未对用户输入做 URL 编码，就存在 HTTP 参数污染：攻击者在 `response` 里用 `%26`、`%3d` 注入 `&secret=<该验证码服务公开的 staging 测试 secret>`，最终请求变为 `response=anything&secret=<测试密钥>&secret=<应用真实密钥>`；校验 API 只取第一个同名 `secret`，于是改用攻击者给的"恒通过"测试密钥校验，返回 `success: true`，无需真正完成验证即可通过。

## 原理

- **正常流程**：前端把用户解题结果（token/hash）POST 回站点，Web 应用服务端再以 `response=<答题值>&secret=<应用 secret>` 向第三方验证码服务的校验 API（`/api/siteverify` 这类端点）查询，API 返回 `{"success": true}` 后应用放行。
- **漏洞根因——字符串拼接 + 未编码**：示例代码 `url = "…/siteverify?response=" + CaptchaResponse + "&secret=" + Secret;` 直接用字符串拼接生成 URL。`CaptchaResponse` 完全由攻击者控制且未 URL 编码，攻击者可携带 `anything%26secret%3d<test-secret>`；应用解码/转发后，查询串变成 `response=anything&secret=<test-secret>&secret=<app-secret>`，凭空多出一个 `secret` 参数（HTTP 参数污染）。
- **为什么能生效——同名参数取第一个**：该校验 API 对同一请求中的同名参数只认第一个 `secret`、忽略后续。由于应用模板是 `response=…&secret=…`，注入进 `response` 的 `&secret=…` 恰好排在应用真实 `secret` 之前，成为 API 采用的那个。
- **"恒通过"测试密钥**：验证码服务为便于开发者在 staging 环境关闭校验，在公开文档里给出了一对固定测试密钥（site key 与 secret），用它们调用校验 API 永远返回 `success: true`。攻击者把测试 secret 注入，就把任意伪造的 response 变成了"合法答案"。测试 site key 为 `6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI`，测试 secret 为 `6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe`。
- **为何部分站点不可利用**：若应用拼接顺序是 `secret` 在前、`response` 在后，注入的 `&secret=` 会落到真实 secret 之后而被 API 忽略；若应用对 response 做了 URL 编码，`&` 与 `=` 不会成为参数分隔符，HPP 不成立。原文按公开代码搜索估计：约 60% 的集成实现用字符串拼接，其中约 5–10% 属于 response 在前、secret 在后的顺序，综合约 3% 的站点可利用。
- **上游修复**：校验 API 之后已改为遇到两个同名参数即返回错误（服务端修复，应用无需改动），说明"首个同名参数生效"正是被利用的行为。

## 触发条件

- 应用把客户端可控的验证码 `response` 值未经 URL 编码直接拼进发往验证码服务校验 API 的查询串（HPP 条件成立）；
- 应用拼接顺序为 `response` 在前、`secret` 在后（注入的 secret 才能成为第一个同名参数）；
- 校验 API 对同名参数取第一个值；
- 该服务文档公开的"恒通过"测试 secret 在线上校验接口可用。

## 利用步骤

1. 提交一次验证码结果，确认应用服务端会向第三方验证码服务发起 `response=…&secret=…` 形式的校验请求，并判断拼接顺序（response 在 secret 之前）及是否做 URL 编码。
2. 取该验证码服务文档公开的测试 secret（恒通过密钥）。
3. 将答题字段替换为 `anything%26secret%3d<测试secret>`（`%26` 为 `&`、`%3d` 为 `=` 的 URL 编码）。
4. 应用拼出的上游请求变成 `response=anything&secret=<测试secret>&secret=<应用secret>`，API 取第一个 secret 校验恒成功，应用据此放行。

## PoC

```http
POST /verify-captcha-response HTTP/1.1
Host: target-app

response=anything%26secret%3d6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe
```

应用侧随之向验证码服务发出的请求（示意）：

```http
POST /api/siteverify HTTP/1.1
Host: <captcha-service>

response=anything&secret=6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe&secret=<APP_SECRET>
```

上游返回 `{"success": true}`，应用放行。字段名以目标应用实际使用的答题参数名为准。

## 变体与关联

- **一般化**：任何"服务端用字符串拼接把用户输入放到第三方/内部 API 查询串中、且目标只取同名参数首值"的调用点都可注入——参见 [[web-generic-sspp-forgot-password-field-reset-token-admin-takeover]]（SSPP 拼内部 API 查询串注入 field/reset_token）。
- **关联**：[[web-generic-auth-hpp-duplicate-param-auth-data-mismatch]]、[[web-generic-auth-hpp-json-duplicate-payeeid-alias-phone-idor]]（HPP 导致的认证/业务数据不一致）、[[web-generic-auth-captcha-client-side-only-validation-bruteforce]]（同类验证码校验缺陷）。
- **边界**：应用做 URL 编码、拼接顺序 secret 在前、或校验 API 拒绝重复参数名时均失效（前者为上游已部署的修复）。

## 检测与防御

- **防御**：构造对外请求时用字典/QueryBuilder 做 URL 编码，不要字符串拼接；校验 API 服务端对重复参数名直接报错；对验证码 response 做格式校验（应为服务签发的 token 形态）。
- **检测**：应用发往验证码校验 API 的请求中出现两个同名 `secret` 参数；答题字段含 `%26secret%3d`、`%26` 等编码分隔符；验证码判成功但 response 明显不是合法 token。
- **审计**：在代码中搜索向验证码校验端点拼接 URL 的写法（字符串 `+` 连接未编码的用户输入），并核对参数顺序。
