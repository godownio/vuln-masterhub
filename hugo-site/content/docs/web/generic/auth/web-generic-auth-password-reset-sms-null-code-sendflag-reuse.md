---
id: web-generic-auth-password-reset-sms-null-code-sendflag-reuse
title: 密码找回短信码默认 null + send_flag 跨流程复用：重开找回流程后用字面量 null 重置任意账号密码
type: scenario
domain: web
path: web/generic/auth
technique: password-reset-sms-default-null-sendflag-reuse
tags:
- web
- auth
- password-reset
- sms-code
- logic-flaw
- account-takeover
- null-comparison
- state-machine
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V981
  verified_at: '2026-11-20T23:37:37+08:00'
  notes: 已对照原文与全部12张图片核对：01-12 完整覆盖账号+图形验证码、短信码页、获取成功提示、填字面量 null、重置页、密码修改成功及新密码登录；03 的 Burp 响应 result 重置密码成功与 findPassword.do 端点属实。send_flag 与默认 null 均为作者黑盒推断，卡片已按推断措辞并标注端点以实际抓包为准，判断成立。未对真实目标验证。
url: /docs/web/generic/auth/web-generic-auth-password-reset-sms-null-code-sendflag-reuse/
draft: false
kb_aliases:
- send_flag 复用
- 短信验证码默认 null
- 找回密码重开流程 null 绕过
- 验证码重置为 null
- 密码找回逻辑漏洞
- 学号账号接管
---

## 一句话结论

当找回密码流程把“是否发过短信验证码”的标记（send_flag）放在 cookie/session 中且一次发送后跨流程保持为真，而每次重新进入“通过手机找回密码”时又把待比对的短信验证码重置为默认的 null，攻击者可以：先对受害者账号走一次找回并点一次“获取验证码”，再重新打开找回流程、重新输入同一账号，不再发短信，直接在验证码处提交字面量 `null`，后端因“默认码为 null + 发送标记已置真”而放行，进入重置页改掉受害者密码并登录。

## 原理

- **状态机两段状态被拆开**：找回流程的后端状态至少有两个字段——`send_flag`（是否已发送验证码，默认 false，发码后置 true）与短信验证码值（默认 null）。正常流程要求二者同时满足；漏洞在于进入“短信验证码”步骤时验证码会被重置为 null，而 `send_flag` 不会跟着重置，并且它绑定在 cookie/session 上，可以跨多次找回流程复用。
- **重开流程制造“flag 真、code 默认”的组合**：第一次完整走到短信页并点击“获取验证码”，`send_flag` 被置真、验证码变成真实值；此时返回“通过手机找回密码”重新输入同一账号，后端在发码前先把验证码重置为默认 null，而 `send_flag` 仍为真；于是“未发送验证码”的校验通过，接下来比对提交值与默认 null，提交 `null` 即命中。
- **为什么是字面量 `null`**：黑盒只能确认提交字符串 `null` 会通过。合理猜测是后端把默认验证码存为 null（或字符串 `"null"`/JSON null），且比较逻辑对该默认值与字面量 `null` 相等；不同实现可能是弱类型比较、反序列化把 `"null"` 还原为 null、或默认值本身就是字符串 `"null"`。具体语言/比较方式需按目标验证。
- **为什么必须同一账号**：`send_flag` 与验证码/账号或会话绑定；换账号会重新初始化状态，重置到默认 null 的前提不成立。
- **与“篡改响应包”的关系**：把响应中的 fail 改成 success 只能骗过前端进入下一步（说明前端信任响应包推进步骤），后端仍会校验短信结果，因此单靠响应篡改会在重置时失败；真正的绕过是默认 null + send_flag 复用的后端状态缺陷。

## 触发条件

- 存在多步“通过手机找回密码”流程，且后端自行根据账号查询用户是否存在（可先枚举/收集学号、工号等账号）。
- `send_flag`（或等价的“已发送验证码”标记）存储在 cookie/session 且重开找回流程时不被重置，能跨流程复用。
- 未发送验证码时，后端用于比对的验证码默认值为 null 或 `"null"`，且提交字面量 `null` 能通过其比较逻辑。
- 攻击者能反复进入找回流程并提交表单（无验证码/频率限制阻挡）。

## 利用步骤

1. 信息收集获得受害者账号（如学号/工号），在找回密码页输入账号 + 图形验证码，进入“手机短信验证码验证”步骤。
2. 点击“获取验证码”，确认页面提示“获取短信验证码成功”。这一步把后端 `send_flag` 置为真，真实验证码已下发给受害者手机（攻击者不需要）。
3. 返回/重新点击“通过手机找回密码”，重新输入**同一个账号** + 图形验证码，再次进入短信验证码步骤。
4. 这次不要点“获取验证码”，直接在验证码输入框填 `null` 并提交。后端此时验证码已被重置为默认 null，`send_flag` 仍为真，校验通过。
5. 进入“手机验证&重置密码”页，设置新密码，页面提示“密码修改成功”。
6. 用受害者账号 + 新密码登录，验证接管成功。

## PoC

无自动化 PoC；按页面流程的请求序列示意（端点名以实际抓包为准）：

```http
POST /findPassword/findPassword.do      # 第1轮：账号+图形验证码
account=victim&captcha=xxxx

POST /findPassword/sendSms.do           # 点击获取验证码：send_flag=true
account=victim

GET  /findPassword/findPassword         # 重新进入找回流程（重置 code 为 null，flag 保留）

POST /findPassword/findPassword.do      # 第2轮：同一账号+新图形验证码
account=victim&captcha=yyyy

POST /findPassword/checkSmsCode.do      # 不点发送，直接提交字面量 null
account=victim&smsCode=null

POST /findPassword/updatePassword.do    # 进入重置页改密
account=victim&newPassword=Attacker123
```

关键点：第二次进入流程的账号必须与第一次相同；验证码字段提交字面量 `null`（不同实现可尝试空串、`NULL`、`nil` 等默认哨兵值）。

## 变体与关联

- **默认哨兵值探测**：若后端默认值是空串，提交空验证码即可（参见 [[web-generic-auth-sms-code-empty-field-arbitrary-register-login]]）；若默认值是 `"null"` 字符串或 JSON null，则提交 `null`。黑盒时依次尝试空串、`null`、`NULL`、`nil`。
- **与响应篡改 + sid 复用卡的区别**：[[web-generic-auth-password-reset-response-tamper-sid-reuse]] 是篡改验证码校验响应并复用发码请求的 sid 跨用户重置；本卡不改响应（响应篡改只能进前端下一步），核心是默认 null 与 send_flag 的服务端状态复用。
- **与步骤参数跳过卡的区别**：[[web-generic-auth-password-reset-step-param-final-skip-username-cookie]] 是把 step 直接改到最后一步并篡改用户名 cookie；本卡保持正常步骤顺序，只在短信码状态上做文章。
- **同类状态缺陷**：多步流程中把“已完成某步”的标记与“该步数据”分开存储、重开流程只重置数据不重置标记，都会产生类似绕过；检测时应对“每次进入流程都完整重置所有状态”做检查。

## 检测与防御

- 找回密码状态全部保存在服务端会话中，且以一次“重置事务 ID”绑定账号：重新进入流程时同时重置 `send_flag` 与验证码，旧事务作废。
- 禁止用 null/空串作为验证码的合法默认值；比对前显式判空，只有“已发送且未过期、与本次事务/账号绑定的真实验证码”才允许通过。
- 前端步骤推进只作展示，后端每个接口独立校验前置状态；不要因为响应包/客户端参数显示成功就放行。
- 对同一账号高频率重开找回流程、多次发送验证码做限频与告警；登录/改密日志关联同一会话的异常流程。
