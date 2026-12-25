---
id: web-generic-auth-captcha-binding-id-client-controlled-replay
title: 图形验证码复用：绑定 ID（verifyId/uuid）由客户端固定或直接使用独立验证码链接，校验后不作废，重放登录包爆破口令
type: scenario
domain: web
path: web/generic/auth
technique: captcha-binding-id-client-controlled-replay
tags:
- web
- auth
- captcha
- brute-force
- replay
- business-logic
- verifyid
- uuid
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1106
  verified_at: '2026-12-13T02:43:33+08:00'
  notes: 已对照原文19图核对：verifyId/uuid/独立链接三种复用与10次重放判定属实；修正PoC取图端点与配对值（/ius/verify/verifyImg、verifyId 255475120867328、captcha 3923），均已同步staging
url: /docs/web/generic/auth/web-generic-auth-captcha-binding-id-client-controlled-replay/
draft: false
kb_aliases:
- 验证码复用 verifyId
- 验证码 uuid 绑定复用
- 验证码链接复用
- captcha replay
- 验证码校验后不作废
- 重放登录包绕过验证码
---

## 一句话结论

当图形验证码的绑定标识（`verifyId`、`uuid`）由客户端在请求里自行携带、或验证码可由独立链接单独获取，而服务端校验后**不消费/不作废**该验证码时，攻击者只需识别一次验证码并保持"绑定 ID + 答案"不变，反复重放登录请求即可让每次尝试都通过验证码校验，把"每次爆破都要过验证码"降级为"识别一次、无限重放"，用于口令爆破。

## 原理

- **验证码防护的前提是一次性**：服务端应在每次校验后删除/轮换验证码（无论登录成败），使每次尝试都需要新的答案。若校验只做"提交值 == 存储值"的比对而不作废，同一组（绑定 ID，答案）在有效期内可无限复用。
- **绑定 ID 由客户端控制是放大因素**：有的实现用 `verifyId`/`uuid` 把"某张验证码图片"与"某次登录提交"关联——验证码接口接收该 ID，登录包也回传同一 ID。若 ID 由客户端生成/选择而非服务端会话隐式绑定，攻击者可以把 ID 固定下来，长期使用同一张已识别的验证码；服务端也无法区分"正常用户第二次刷新后提交"与"攻击者重放"。
- **独立验证码链接**：有的系统验证码由独立端点生成（如 ASP.NET 的 `CheckCode.aspx`），登录页显示的图片与链接直取的不一定是同一张；这类端点通常"每请求生成一张、以最新一张为准"。测试时常出现：页面自带验证码提交报"验证码错误"，而右键新链接取得的验证码却能通过登录——说明服务端校验的是该链接生成的最新验证码，且登录成功后不销毁。
- **判定谓词**：错误验证码返回"验证码错误"；正确验证码 + 错误口令返回"用户名不存在或密码错误"（或 `LOGIN_USER_PASSWORD_WRONG` 一类）。固定验证码值重放 10 次以上，只要响应持续是"密码错误"而不再出现"验证码错误"，即证明验证码复用成立，可挂字典跑口令。
- **为什么能绕过**：验证码的"随机性 + 一次性"两个属性都被破坏——答案只识别一次（随机性不再起作用），绑定关系保留在客户端手里（一次性失效）。

## 触发条件

- 登录/后台入口启用图形验证码，且验证码校验只比对不消费（失败后不删除/不轮换）。
- 绑定标识（`verifyId`/`uuid` 等）出现在验证码请求与登录请求中，且由客户端回传（服务端未与 session/nonce 强绑定），或验证码可由独立链接直接获取。
- 验证码生成接口与登录接口分离，生成接口"取最新一张"（后取会顶掉前一张，但已取得的一张可反复使用）。
- 目标无账号锁定、IP/设备限速或失败次数阈值（或阈值远高于字典规模），否则复用仍需配合限速绕过。
- 攻击者能识别一次验证码（人工或 OCR）。

## 利用步骤

1. 打开登录页，右键"在新标签页打开"验证码图片，观察 URL 参数（常见 `verifyId`、`uuid`、时间戳等）；删除关键参数看报错（如 `Required String parameter 'verifyId' is not present`），确认绑定字段。
2. 抓一次登录请求，核对请求体中是否回传同一绑定字段与验证码答案；输入错误验证码，记录"验证码错误"响应；输入正确验证码 + 错误口令，记录"用户名或密码错误"响应。
3. 固定绑定 ID 与正确验证码答案，连续重放登录请求 10 次以上（只改口令）：若响应始终是"用户名或密码错误"而无"验证码错误"，验证码复用成立。
4. 变体确认：无显式绑定字段时，直接用验证码链接的图片值提交登录；若页面图片失败而新链接图片成功，以新链接为准。可再开一个验证码链接验证"后取顶掉前一张"，确认服务端只保存最新一张。
5. 把登录请求送入 Burp Intruder/脚本，password 设为字典变量、验证码与绑定 ID 固定，按响应关键字/长度筛出成功登录；注意验证码有效期，必要时在有效期内完成批量尝试。

## PoC

绑定 ID（verifyId）型：

```http
GET /ius/verify/verifyImg?verifyId=255475120867328 HTTP/1.1
Host: target

POST /us/user/login HTTP/1.1
Host: target
Content-Type: application/json

{"loginNameOrMobile":"admin","password":"<candidate>","encryptType":1,
 "verifyCode":"f2mk","verifyId":"255475120867328"}
# 重放：verifyCode/verifyId 不变，仅换 password；持续返回“用户名不存在或密码错误”即复用成功
```

uuid 绑定型：

```http
GET /.../captcha?uuid=9691564963 HTTP/1.1
Host: target

POST /.../login HTTP/1.1
Host: target
Content-Type: application/json

{"svcCont":{"userName":"admin","captcha":"3923","password":"<candidate>","uuid":"9691564963"}}
# 重放时 captcha 与 uuid 保持一致
```

独立验证码链接型（ASP.NET 等）：

```http
GET /CheckCode.aspx HTTP/1.1
Host: target            # 取图片识别出验证码值，如 HL22

POST /Handler/Login.ashx?userID=admin&password=<candidate>&checkCode=HL22&ssnlist= HTTP/1.1
Host: target
# 固定 checkCode 重放，响应从“验证码错误”变为“用户名错误/密码错误”即说明验证码已过
```

## 变体与关联

- **与 session 复用型的区别**：[[web-generic-auth-captcha-client-refresh-session-reuse]] 依赖同一会话 Cookie 中未轮换的验证码；本卡的绑定关系在请求参数（verifyId/uuid）或独立验证码链接上，不依赖 session 保持，PoC 与测试点不同，评测时两类都要试。
- **产品化案例**：[[web-generic-auth-yccms-captcha-reuse-login-bruteforce]]（同一会话验证码只校验一次 + 响应 2/1 判定）。
- **其他验证码绕过方向**：前端只校验（[[web-generic-auth-captcha-client-side-only-validation-bruteforce]]）、验证码参数可控/万能码（[[web-generic-auth-captcha-parameter-controlled-universal-code]]）、答案回显（[[web-generic-auth-image-captcha-answer-response-echo]]）；本卡是"服务端校验但不作废 + 客户端可控绑定"的组合。
- **边界**：验证码与服务端一次性 nonce 强绑定且校验即删除、或每次失败强制轮换并限速时，复用失效，只能退回每次 OCR；绑定 ID 由服务端会话隐式下发且攻击者无法预取时同样失效。

## 检测与防御

- **一次性消费**：登录校验取出验证码后立即删除/轮换（无论成败）；绑定 ID 与答案在服务端一次性使用。
- **服务端绑定**：`verifyId`/`uuid` 等标识由服务端生成并与 session/nonce 强绑定，不接受客户端自选；验证码生成与校验逻辑分离，生成接口不得"互相顶掉"或长期有效。
- **限速与锁定**：按账号 + IP + 设备指纹限制失败次数并告警；同一绑定 ID/验证码被多次提交时直接判定异常（正常用户不会用同一验证码登录两次以上）。
- **检测特征**：同一 verifyId/uuid/checkCode 在短时间内伴随大量不同 password 的登录请求；同一验证码图片 URL 被反复使用；响应持续为"密码错误"而验证码错误计数为零；验证码接口请求量与登录请求量严重不成比例（一次取图、多次登录）。
