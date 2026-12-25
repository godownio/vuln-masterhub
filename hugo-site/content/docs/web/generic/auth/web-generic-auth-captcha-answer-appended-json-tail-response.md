---
id: web-generic-auth-captcha-answer-appended-json-tail-response
title: 图形验证码图片响应体末尾附加 JSON：image/jpeg 响应文末 JSON 的 captcha 字段直接泄露验证码答案，登录图形验证码形同虚设
type: scenario
domain: web
path: web/generic/auth
technique: captcha-image-response-tail-json-answer-leak
tags:
- web
- auth
- captcha
- response-echo
- info-leak
- logic-flaw
- bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1344
  verified_at: '2026-12-17T04:04:49+08:00'
  notes: 已对照原文全文与13张截图核对：GET 请求参数、image/jpeg 响应 Content-Length 1725 与 JPEG 字节后尾部 JSON 的 body.captcha=1150、页面验证码与返回包一致均与原文/截图一致；未复跑。
url: /docs/web/generic/auth/web-generic-auth-captcha-answer-appended-json-tail-response/
draft: false
kb_aliases:
- 验证码响应文末泄露答案
- 图片响应附带 JSON captcha
- 图形验证码答案回显
- 验证码图片响应尾随 JSON
- captcha 字段泄露
---

## 一句话结论

登录页的图形验证码请求返回 `Content-Type: image/jpeg` 的图片响应，但图片字节后面的文末还拼了一段 JSON（`{"body":{...,"captcha":"1150",...}}`），直接泄露了当前验证码的答案；攻击者从响应体尾部解析出 `captcha` 字段再原样提交登录，图形验证码完全失效，可自动化爆破/登录。

## 原理

- 图形验证码是 challenge-response：服务端生成随机答案、把它存进 session 并把图片返回给客户端，客户端提交输入后服务端比对。
- 该接口在返回验证码 JPEG 图片（Content-Type: image/jpeg、Content-Length: 1725）的同时，把一段业务 JSON 直接追加在图片二进制之后（响应“文末”），其中 `captcha` 字段就是本次验证码的明文答案（原文图 04：`{"body":{"targetTran":"...","captcha":"1150","errorMsg":"...","header":{}}`）。
- 这种“图片+JSON 混在一个响应体”通常来自接口复用/统一 JSON 包装：前端把响应里图片部分当图渲染、把尾部 JSON 当业务数据；对攻击者而言，任何能读原始响应体的手段（Burp/curl/脚本）都能拿到答案。
- 拿到答案后无需 OCR：每次请求验证码 → 从响应尾部 JSON 取 `captcha` → 填入登录请求的验证码字段，即可无限次自动化提交，登录爆破/撞库不再受图形验证码阻挡。
- 原文还在响应中看到 `captcha` 字面值与页面图片内容吻合（图 05 标注“返回的图形验证码与返回包中一致”），证实该字段就是答案。

## 触发条件

- 图形验证码接口的响应体（图片二进制尾部附带 JSON，或响应头/前端变量）中包含验证码答案字段（如 `captcha`）。
- 验证码与会话/请求绑定，提交时服务端用同一 session 比对。
- 登录或其他被验证码保护的接口没有额外频控/锁定。

## 利用步骤

1. 抓取登录页获取图形验证码的请求（原文 GET 带 `rqId/type/versionNo/channelCode/clientIP/securityFlag/macCode/macValue/packageType/format=JSON/CI...` 等参数，Accept 为 image/png、image/svg+xml 等）。
2. 查看原始响应体：`Content-Type: image/jpeg`，但二进制 JPEG 流转完后文末还有 JSON，字段 `body.captcha`（如 `1150`）即答案。
3. 写脚本每次请求验证码：读响应体尾部（定位 `{` 或按文本截取 JSON），解析 `captcha` 值。
4. 把该值填入登录请求的图形验证码字段，与账号口令一起提交。
5. 循环字典批量尝试（每次重新取码并解析答案即可）。

## PoC

```http
GET /<captcha-path>?rqId=A1&type=K&versionNo=0.1&channelCode=204&clientIP=1.1.1.1&securityFlag=0&macCode=0&macValue=0&packageType=00&format=JSON&CI=<token> HTTP/1.1
Host: <target>
Accept: image/png, image/svg+xml, image/jxr, image/*;q=0.8
```

```http
HTTP/1.1 200 OK
Content-Type: image/jpeg
Content-Length: 1725

<JPEG 二进制> ... {"body":{"targetTran":"...","captcha":"1150","errorMsg":"...","header":{}}}
```

```text
# 从响应体尾部 JSON 取 captcha=1150，作为图形验证码填入登录请求
```

## 变体与关联

- 同类：[[web-generic-auth-image-captcha-answer-response-echo]]（发送验证码接口 JSON 响应直接返回 verificationCode）；本卡是验证码图片响应尾部混入 JSON 泄露 captcha。
- 同类：[[web-generic-auth-captcha-cookie-md5-token-online-lookup]]、[[web-generic-auth-captcha-parameter-controlled-universal-code]]、[[web-generic-auth-captcha-client-side-only-validation-bruteforce]]。
- 自动化提示：可用 Burp Extractor 从响应体中正则提取 `captcha` 并用 Macro/Repeater 带入后续请求（原文末尾提到的思路）。
- 边界：响应只返回干净图片且答案只存服务端时无效。

## 检测与防御

- 验证码接口响应只返回图片本身或一次性 opaque token，绝不在响应中携带答案（哪怕是附加 JSON）。
- 检查接口响应的 Content-Type 与内容是否一致（图片响应不应夹带 JSON）；答案只存服务端 session，校验后立即作废。
- 登录接口加次数限制/锁定与风控。
- 检测：对验证码接口的响应体解析、短时间高频取码后紧跟登录尝试。
