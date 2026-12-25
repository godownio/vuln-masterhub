---
id: web-generic-sspp-forgot-password-field-reset-token-admin-takeover
title: 服务端参数污染（SSPP）：忘记密码把 username 拼进内部 API 查询串，%26 注入 field=reset_token + %23 截断取回管理员重置令牌
type: scenario
domain: web
path: web/generic
technique: sspp-query-string-field-injection-reset-token
tags:
- web
- api
- sspp
- parameter-pollution
- password-reset
- token-leak
- account-takeover
- burp-intruder
- business-logic
cve: []
severity: critical
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1064
  verified_at: '2026-12-11T13:09:30+08:00'
  notes: 已通读全文并核对SSPP链全部关键图（19/22/23/24/25/26/27/28/31/32/33/34/35/36）：forgotPassword.js的reset_token重定向、%26注入field=reset_token取回管理员令牌、%23截断与field枚举、重置页与/admin登录均与卡片一致；另抽查未读图中02/04/06/07/10（PATCH+application/json改价0元）与11/14/16/17（chosen_discount.percentage=100零元购），确认worker跳过理由所引既有verified卡（payment-amount-tamper、order-ticket-price-hidden-zero、discount-parameter-client-tamper、mass-assignment-order-status）覆盖成立；原文为PortSwigger Academy实战，无组件版本；无来源URL泄漏
url: /docs/web/generic/web-generic-sspp-forgot-password-field-reset-token-admin-takeover/
draft: false
kb_aliases:
- 服务端参数污染
- Server-Side Parameter Pollution
- SSPP
- 内部 API 参数注入
- '%26 注入参数'
- '%23 截断查询串'
- field=reset_token 泄露
- 忘记密码令牌窃取
---

## 一句话结论

忘记密码接口 `POST /forgot-password` 把用户可控的 `username` 未编码地拼进对内部 API 的请求 `GET /users/search?name=<username>&publicProfile=true`；把 username 写成 `administrator%26field=reset_token` 即可向内部请求注入 `field` 参数，内部 API 按该字段返回结果并被外层响应带回，从而把 administrator 的密码重置令牌 `reset_token` 泄露出来；再访问 `/forgot-password?reset_token=<token>` 重置管理员密码并登录后台，完成账户接管。`%23` 还能截断内部查询串尾部参数，用于触发/确认污染效果。

## 原理

- **SSPP 的成立前提**：外层应用把用户输入嵌入到对内部 API 的服务端请求中，但不做编码/白名单。用户输入里的 URL 分隔符（`&`、`#`、`=`）若以百分号编码进入外层参数，服务端解码后拼进内部 URL 时就成了结构字符，可以新增、覆盖或截断内部参数。
- **确认注入面**：`username=administrator%26x=` 使内部请求变成 `name=administrator&x=&publicProfile=true`，内部 API 返回 "Parameter is not supported"——说明 `&x=` 被解析为独立参数，注入成立。
- **覆盖尝试**：`username=administratora%26username=colors` 返回对第一个值的 "Invalid username"，说明该内部 API 的重复参数取第一个（Node/Express 风格），用同名参数覆盖不可行，应改为注入其他参数名。
- **`%23` 截断**：`username=administratora%23a` 解码后内部请求为 `name=administratora#a&publicProfile=true`，`#` 之后被当作片段丢弃，尾部 `&publicProfile=true` 被截掉，内部 API 报 "Field not specified"——证明截断成功，也说明内部 API 依赖查询串中的 field 类参数。注意外层必须发送 `%23`：直接写 `#` 会被浏览器/客户端当成分片，不会传给服务端。
- **注入有效参数 `field`**：`username=administrator%26field=reset_token` 让内部请求携带 `field=reset_token`；内部搜索 API 按 field 决定返回哪个字段，并把结果回传给外层忘记密码逻辑（正常用于按 username/email 查账户）。`field=` 为空时返回 "Invalid field"，用 Burp Intruder + 字段字典枚举出合法值 `username`、`email`，进而试出 `reset_token`。
- **为什么能接管管理员**：内部 API 对 `name=administrator` 返回 `{"result":"<token>","type":"reset_token"}`；外部响应原样带出 token。前端脚本 `forgotPassword.js` 又提供了 `?reset-token=` → `/forgot-password?reset_token=` 的重定向逻辑，攻击者直接用该 token 进入重置页面改密，登录 /admin 取得管理员权限。

## 触发条件

- 存在"前端接口调用内部 API"的结构：外层参数被拼进内部请求的查询串/路径/JSON，且未编码或未做字符白名单；
- 内部 API 支持额外查询参数（如 field）并根据其值返回不同数据，结果会回显到外层响应；
- 攻击者能控制外层参数并发送 `%26`、`%23` 等编码字符；
- 目标账户（如 administrator）存在，且重置令牌可被 field 参数取出。

## 利用步骤

1. 在登录页点"忘记密码"，抓取 `POST /forgot-password`（字段 `csrf`、`username`），正常提交观察响应结构。
2. 注入无效参数验证内部解析：`username=administrator%26x=`，若返回 "Parameter is not supported" 说明 `&` 生效。
3. 尝试同名覆盖：`username=administratora%26username=colors`，据响应判断内部 API 取第一个还是最后一个参数。
4. 用 `%23` 截断：`username=administratora%23a`，若报 "Field not specified" 等错误，说明尾部参数被截掉、查询串可操控。
5. 注入 `field=` 并用 Burp Intruder 枚举合法字段：`username=administrator%26field=§word§`，得到 username、email 等；把 `reset_token` 作为候选字段提交。
6. 取回令牌：`username=administrator%26field=reset_token`（也可再加 `%23` 截断），从响应 `result` 读取 token。
7. 访问 `/forgot-password?reset_token=<token>` 进入重置页，设置新密码，使用 administrator 登录后台确认接管。

## PoC

```http
# 1) 验证 SSPP：注入无效参数
POST /forgot-password HTTP/1.1
Content-Type: application/x-www-form-urlencoded

csrf=<csrf>&username=administrator%26x=
# → 400 "Parameter is not supported"（&x= 成为内部请求的独立参数）

# 2) 注入有效参数，泄露重置令牌
csrf=<csrf>&username=administrator%26field=reset_token
# → 200 {"result":"<reset_token>","type":"reset_token"}

# 3) 带截断的等价写法
csrf=<csrf>&username=administrator%26field=reset_token%23
```

```text
# 原文实测：field=username → administrator；field=email → 邮箱；
# field=reset_token → hjcff...srie；拼接 /forgot-password?reset_token=<token>
# 重置 administrator 密码后成功登录 /admin。
```

## 变体与关联

- 同名参数覆盖：若内部 API 取最后一个参数（如部分 PHP 实现），可用 `...%26name=administrator` 覆盖原用户名；取第一个时（Node/Express）应改为注入其他参数名，本卡即后者。
- 路径注入：REST 内部 API 把用户输入拼进路径时，可用 `%2f..%2fadmin` 等路径遍历改写目标资源（如 `/api/private/users/peter/../admin`）。
- 结构化数据注入：内部请求为 JSON/XML 时，用 `peter","access_level":"administrator` 一类负载向内部对象注入字段，或利用解码后再拼接的二次编码问题。
- 与 HTTP 参数污染（HPP，同名参数在前后端解析不一致）相关但不同：SSPP 污染的是"服务端发给内部 API"的参数，HPP 污染的是"进入应用自身"的同名参数。
- 防御失效的根因与 HPP 相同：拼接字符串构造请求。使用参数化/结构化客户端（如把参数作为 map 传给 HTTP 客户端库并做 URL 编码）即可消除。

## 检测与防御

- 检测：外层参数出现 `%26`、`%23`、`%3f` 等编码分隔符后，内部服务收到异常参数/报错；同一会话对忘记密码接口使用字段字典枚举（Burp Intruder 特征）；内部 API 请求日志出现 `field=reset_token` 等非预期参数。
- 防御：禁止把用户输入直接拼进内部请求；使用 HTTP 客户端库的参数 API 并统一 URL 编码；对 username 做格式白名单（如仅字母数字）；内部 API 对调用方做参数白名单与鉴权（外部请求不应能指定 field）；错误消息统一化，不暴露 "Parameter is not supported"/"Field not specified" 等内部细节；重置令牌仅通过邮件发送且一次性、短有效期。
