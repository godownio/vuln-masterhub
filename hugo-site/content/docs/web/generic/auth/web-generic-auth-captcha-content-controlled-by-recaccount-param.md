---
id: web-generic-auth-captcha-content-controlled-by-recaccount-param
title: 图形验证码内容由请求参数决定：tranVerificationCode.do 的 recAccount 被当作验证码内容，传 recAccount=1234 图片就显示 1234，自选验证码通过校验
type: scenario
domain: web
path: web/generic/auth
technique: captcha-content-controlled-by-request-param
tags:
- web
- auth
- captcha
- parameter-tampering
- logic-flaw
- bypass
- sms
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1344
  verified_at: '2026-12-17T04:04:53+08:00'
  notes: 已对照原文全文与13张截图核对：tranVerificationCode.do 的 recAccount 参数、改为 1234 后图片显示 1234（请输入图片中彩色大号数字）、随后交易成功均与原文/截图一致；未复跑。
url: /docs/web/generic/auth/web-generic-auth-captcha-content-controlled-by-recaccount-param/
draft: false
kb_aliases:
- recAccount 控制验证码
- 图形验证码内容可控
- 验证码我说了算
- tranVerificationCode.do 验证码绕过
- 自选图形验证码
---

## 一句话结论

交易流程中获取图形验证码的接口 `/plate/tranVerificationCode.do` 把请求参数 `recAccount` 直接当作图形验证码的内容来生成图片：攻击者把 `recAccount` 改成 `1234`，返回的验证码图片上就显示 1234（页面提示“请输入图片中彩色大号数字”），于是攻击者自己指定验证码答案，轻松通过校验，绕过图形验证码对短信动态码发送/交易的频率限制。

## 原理

- 正常流程：发起交易 → 安全认证方式选“手机动态验证码” → 获取短信验证码前需先校验图形验证码；图形验证码应由服务端随机生成且答案保密。
- 该接口生成图形验证码时，从请求参数 `recAccount`（本应是收款/账户相关字段）取值作为要渲染的验证码文字，客户端传入什么，图片就画什么，服务端保存的答案就是这个值。
- 因此攻击者自选 `recAccount=1234` 后，页面验证码图片显示的正是 1234；他自己知道答案，可以无碍通过图形验证码校验，后续每次交易/发送短信的图形验证码限制全部失效。
- 属于“验证码生成参数可控”的极端形态：不是字符集/尺寸影响随机性，而是验证码答案本身直接来自请求参数（客户端可控输入）。
- 危害：可自动化批量发起交易、反复触发短信验证码（短信轰炸/频控绕过），原文演示了修改后页面显示 1234 并成功完成交易（“成功！”）。

## 触发条件

- 获取图形验证码的接口（原文 `/plate/tranVerificationCode.do`）请求参数中有被用作验证码内容的用户可控字段（如 `recAccount`）。
- 服务端按该参数渲染验证码图片并把同一值作为校验答案。
- 后续敏感操作（交易确认、发送短信等）仅依赖该图形验证码做保护。

## 利用步骤

1. 进入需要图形验证码校验的交易/安全认证页面，抓取获取图形验证码请求：
   `GET /plate/tranVerificationCode.do?recAccount=1234567890&recAccountName=&trxCode=02&format=JSON&channel=undefined&businessCode=undefined`。
2. 将 `recAccount` 改为任意自己想要的短字符串（如 `1234`），重放请求。
3. 观察返回的验证码图片：显示的正是 `1234`（原文页面截图为“1234”，提示“请输入图片中彩色大号数字”）。
4. 在验证码输入框提交 1234，通过校验；即可继续获取短信动态码/完成交易。
5. 每次都按自选值请求验证码并提交，脚本化重复即可绕过图形验证码频控（如短信轰炸、批量交易）。

## PoC

```http
GET /plate/tranVerificationCode.do?recAccount=1234&recAccountName=&trxCode=02&format=JSON&channel=undefined&businessCode=undefined HTTP/1.1
Host: <target>
```

```text
# 响应图片显示 1234；在交易确认页的“请输入图片中彩色大号数字”处填 1234 即通过校验
```

## 变体与关联

- 同类“验证码生成参数可控”：[[web-generic-auth-captcha-parameter-controlled-universal-code]]（ThinkCMF charset/尺寸参数可控、万能码、不销毁等）。
- 同类：[[web-generic-auth-captcha-answer-appended-json-tail-response]]、[[web-generic-auth-captcha-cookie-md5-token-online-lookup]]。
- 关联：[[web-generic-auth-sms-bombing-rate-limit-bypass]]（短信频控绕过）。
- 边界：验证码内容由服务端随机生成、请求参数只做索引不参与渲染时无效。

## 检测与防御

- 图形验证码内容只能由服务端加密安全随机数生成，任何请求参数都不能决定验证码文字。
- 接口参数白名单与类型校验（`recAccount` 只作账号标识，不得进入验证码生成逻辑）。
- 图形验证码一次性、短有效期、服务端 session 绑定；敏感操作加服务端频控。
- 检测：验证码接口参数值直接出现在验证码图片文字中的异常请求（参数被改成短数字串）。
