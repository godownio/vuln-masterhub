---
id: web-generic-auth-password-reset-null-code-never-generated
title: 忘记密码重置任意学号：篡改 failure→success 进入重置页后，发送短信被拒导致服务端验证码未生成（默认 null），提交 checkCode=null 即成功
type: scenario
domain: web
path: web/generic/auth
technique: password-reset-null-code-never-generated
tags:
- web
- auth
- password-reset
- sms-code
- logic-flaw
- null-comparison
- response-tampering
- account-takeover
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V993
  verified_at: '2026-11-21T18:08:54+08:00'
  notes: 已对照原文与全部9图(含08局部放大)核对：forgetPasswd1.do 返回 failure|用户信息错误!、篡改 failure 为 success 后进入重置页、发送短信返回非法请求、重置失败响应 failure|null、请求含 checkType=1 且 checkCode=null、响应 success|修改用户成功，均与原文一致。验证码默认 null 为作者据响应推断(卡内已标注)，提交字面量 null 成功为原文实测。dedup 最近候选 sms-null-code-sendflag-reuse 判定为 append_scenario，但本卡发码始终被拒、不存在 send_flag 为真前提，触发条件与请求序列不同，理由成立，保留。未实际复现。
url: /docs/web/generic/auth/web-generic-auth-password-reset-null-code-never-generated/
draft: false
kb_aliases:
- checkCode=null
- failure|null
- 验证码未生成默认 null
- 忘记密码响应包改 success
- 密码重置 null 绕过
- forgetPasswd1.do
- 学号账号接管
---

## 一句话结论

多步“忘记密码”流程中，第一步的响应是纯文本 `failure|用户信息错误!`，前端只按 `success` 前缀决定是否进入重置页，把响应改为 `success|用户信息错误!` 即可推进到重置页面；但这只能骗过前端，后端仍会拒绝发送短信（`非法请求`），因此验证码从未生成、服务端待比对的值保持默认 `null`——直接提交 `checkCode=null`，重置接口就因 `null` 与 `null` 相等而放行，返回 `success|修改用户成功`，仅凭学号即可重置任意同学密码。

## 原理

- **前端只认响应前缀，不认消息内容**：第一步接口（原文 `forgetPasswd1.do`）返回 `text/plain` 的 `failure|用户信息错误!`；把它改成 `success|用户信息错误!` 后页面仍然进入下一步，说明前端只检查 `|` 前的 `success` 字符串，完全忽略后面的错误消息。响应包篡改解决的是“页面推进”，不是认证。
- **后端仍记得第一步失败**：进入重置页后点击“发送短信验证码”，服务端返回 `非法请求`——它在发码前重新校验了上一步的学号+身份证验证结果，认为当前请求非法，所以没有下发短信，也没有生成/写入验证码。
- **验证码默认值为 null**：直接提交重置请求（新密码由页面正常填写，`userName`/`newPasswd`/`password` 是前端 JS 生成的密文）时，失败响应为 `failure|null`——失败原因字段直接是 `null`。作者据此推断：由于发码请求被拒，服务端从未生成验证码，用于比对的验证码值保持默认 `null`。
- **提交字面量 null 命中**：把请求中的 `checkCode` 改为字面量 `null`（其余参数保持页面生成值，`checkType=1`），服务端比较“提交值 `null`”与“存储值 `null`”相等（或宽松比较将二者判等），重置成功，响应 `success|修改用户成功`。
- **根因**：重置接口把“验证码未生成/为 null”当成了合法校验状态；流程中“第一步是否通过”“是否发送过验证码”“验证码是什么”三类状态没有被重置接口完整校验，null 默认值成为可通过的哨兵值。前端加密保护不了该缺陷——攻击者用正常页面填写新密码，只改一个明文字段即可。
- **与单纯改响应包的区别**：本例仅改 response 时，发码被后端拒绝，说明后端并未被响应篡改欺骗；真正完成越权的是 `checkCode=null` 的后端比较缺陷。两者组合才走通完整界面与请求链。

## 触发条件

- 存在多步“忘记密码/找回密码”流程，第一步要求学号+身份证等身份要素，前端根据响应前缀/字段推进页面。
- 发送短信验证码时后端会重新校验前置步骤；前置步骤未通过时返回“非法请求”并不生成验证码。
- 最终重置接口比较的验证码默认值为 null（或字符串 `"null"`），且未拒绝“未生成/空值”状态；提交字面量 `null` 能通过比较。
- 攻击者知道目标账号（学号/工号）即可，无需身份证号与手机号；学号常可从公开名单、班级群、系统页面等处获得。

## 利用步骤

1. 打开忘记密码页，输入目标学号，身份证随意填写或留空，提交第一步并抓响应：`failure|用户信息错误!`。
2. 在 Burp 中把响应改为 `success|用户信息错误!`，放行；前端推进到“重置密码”页面。
3. 点击“发送短信验证码”，确认返回 `非法请求`（后端重新校验第一步失败，未生成验证码）。
4. 在页面正常填写新密码并提交，抓重置请求；观察失败响应 `failure|null`，推断服务端期望的验证码值为 null。
5. 将请求中的 `checkCode` 改为字面量 `null`（保留 `userName`、`newPasswd`、`password`、`checkType=1` 等页面生成值），重放。
6. 响应 `success|修改用户成功` 后，用目标学号 + 新密码登录验证；验证成功即停止，不批量重置。
7. 若一次不成功，按变体依次尝试空串、`"null"`、`NULL`、`nil`、删除字段、JSON null 等默认哨兵值。

## PoC

```http
# 第一步：失败响应（Content-Type: text/plain）
POST /<app>/forgetPasswd1.do HTTP/1.1
Host: target

userName=<学号>&idCard=<任意值>
# 响应：failure|用户信息错误!
# Burp 改为：success|用户信息错误!  → 前端进入重置页
```

```http
# 重置提交：只把 checkCode 改为字面量 null（其余为页面生成的密文参数）
POST /<app>/<...>Passwd3.do HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

userName=<密文>&newPasswd=<密文>&password=<密文>&checkType=1&checkCode=null
# 响应：success|修改用户成功
```

说明：端点名、参数名与密文按原文截图脱敏；`userName`/`newPasswd`/`password` 由页面 JS 加密，攻击者无需解密，只需在页面正常填写新密码后改 `checkCode`。原文未给出完整原始报文。

## 变体与关联

- **与 [[web-generic-auth-password-reset-sms-null-code-sendflag-reuse]] 的差异**：该卡同样利用“短信码默认 null”，但需要先成功发送一次验证码把 `send_flag` 置真、再重开流程复用该标记；本卡中发送验证码始终被后端拒绝（`非法请求`），没有 `send_flag` 为真的前提，验证码从未生成即为 null，触发条件与 PoC 不同。
- **与 [[web-generic-auth-password-reset-response-tampering-sms-bypass]] 的差异**：该卡仅靠把 `success:false/statusCode:500` 改成成功即可完成重置（最终接口不校验服务端凭证）；本卡的响应篡改只能进入页面，后端仍拒绝后续步骤，真正绕过点是 `checkCode=null`。
- **与 [[web-generic-auth-captcha-unset-session-empty-bypass]] 的关联**：同为“验证码未初始化/默认空值 + 宽松比较”，该卡是 PHP 登录 session 中验证码未写入、空串弱比较；本卡是 Java 忘记密码流程中验证码未生成、字面量 null 比较。
- **变体**：默认哨兵值可为空串、`"null"`、`NULL`、`nil`、`0`、JSON null、字段缺失；失败响应中的 `null`/异常信息是探测信号；同类多步流程中任何“未生成的前置凭证默认 null”都可能被直接提交。
- **边界**：重置接口若校验一次性 reset token、服务端会话状态、验证码非空/已发送标记、错误次数限制，或默认值改为随机数，则本链失效；若后端严格比较类型且不接受字符串 `"null"`，需按实际序列化形式调整。

## 检测与防御

- **服务端强校验**：验证码只有“真实生成且已发送、未过期、与本次账号/事务绑定”时才允许比对；未生成、发送失败、过期、为 null/空值一律拒绝；使用严格比较并在比对后立即销毁。
- **流程状态服务端化**：每一步（身份要素校验、发码、重置）都由服务端独立校验前置状态并绑定事务 ID；重置接口不能只看验证码，还要校验第一步的验证结果与发码记录。
- **前端只作展示**：不要仅根据响应前缀/字段推进关键流程；但修复重点是后端，而不是让前端多检查错误消息。
- **检测**：第一步失败后直接调用重置接口、发码接口返回“非法请求”后仍提交重置、`checkCode` 为 `null`/空串/异常类型的请求序列；同一账号短时间内多次重置；重置成功与验证码发送记录不一致的审计告警。
