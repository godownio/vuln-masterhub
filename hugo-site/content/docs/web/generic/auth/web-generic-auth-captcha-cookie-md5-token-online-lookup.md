---
id: web-generic-auth-captcha-cookie-md5-token-online-lookup
title: 图形验证码答案以 MD5 存进 Cookie（base64 包 md5#时间戳#Max-Age#再 base64(md5(答案))）：6 位纯数字可在线 MD5 反查还原，绕过图形验证码限制短信请求
type: scenario
domain: web
path: web/generic/auth
technique: captcha-cookie-md5-token-online-reverse-lookup
tags:
- web
- auth
- captcha
- cookie
- md5
- base64
- sms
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
  verified_at: '2026-12-17T04:04:46+08:00'
  notes: 已对照原文全文与13张截图核对：Set-Cookie _captcha_bankcoas_key 结构（一次 base64 解码得 32hex#毫秒时间戳#604800#base64(md5)，再解码得 297b471a07f3eafe57c016ae8b576e72）、在线 MD5 反查得 559467 与验证码图片一致，均与原文/截图一致；已修正 Cookie 原值一处 base64 抄写错误（V0Ew→V0V3，修正后可正确解码出原文第一层串）；未复跑。
url: /docs/web/generic/auth/web-generic-auth-captcha-cookie-md5-token-online-lookup/
draft: false
kb_aliases:
- 验证码 Cookie MD5 反查
- _captcha_bankcoas_key
- 验证码答案 MD5 泄露
- 客户端验证码 Cookie 双层 base64
- MD5 在线解密图形验证码
- cookie 中的 captcha md5
---

## 一句话结论

获取图形验证码（`GET /.../captcha.htm`）的响应 `Set-Cookie: _captcha_bankcoas_key=...` 里，值是 `base64(32位hex#时间戳#Max-Age#base64(md5(验证码)))` 的拼凑结构；把 Cookie 做一次 base64 解码、取出最后一段再 base64 解码，得到验证码答案的 32 位 MD5。图形验证码是 6 位纯数字，把该 MD5 丢给在线 MD5 反查站即可直接还原出验证码，图形验证码（原本用来限制短信验证码请求频率）形同虚设。

## 原理

- **Cookie 携带客户端验证码状态**：该站点把图形验证码的状态放在客户端 Cookie `_captcha_bankcoas_key` 中（Max-Age=604800，HttpOnly），服务端校验时依据 Cookie 中的哈希判断用户输入的验证码是否正确。
- **Cookie 值的结构**：原文 Cookie 原值 `ZTI5ZTVhNjA4NWY0YjNjNDJhNDE0MjdkNzFjODQxMjUjMTU1MzA0OTI1OTQ3MSM2MDQ4MDAjTWprM1lqUTNNV0V3TjJZelpXRm1aVFUzWXpBeE5tRmxPR0kxTnpabE56ST0=`：
  1. 第一次 base64 解码得 `e29e5a6085f4b3c42a41427d71c84125#1553049259471#604800#Mjk3YjQ3MWEwN2YzZWFmZTU3YzAxNmFlOGI1NzZlNzI=`，按 `#` 分段为「32 位 hex + 毫秒时间戳 + 有效期 604800 + 另一段 base64」。
  2. 最后一段 base64 再解码得 `297b471a07f3eafe57c016ae8b576e72`（32 位 hex，即 MD5）。
- **为什么能还原**：验证码为 6 位纯数字（10^6 空间），其 MD5 在公开 MD5 反查库/在线站点里可直接命中明文；原文对 `297b471a07f3eafe57c016ae8b576e72` 进行在线 MD5 查询，立刻就得到 `559467`，与随后请求返回的验证码图片内容一致。
- **为什么是漏洞**：验证码答案若只以“单向哈希”形式放在客户端，看似没有明文，但低熵（6 位数字）使哈希等价于可逆编码；客户端能读到哈希就能还原答案，图形验证码的人机区分与频控作用失效。
- **触发链**：该图形验证码用于限制短信验证码请求频率——还原答案后即可带正确验证码自动化反复请求短信验证码（短信轰炸/频率绕过）。

## 触发条件

- 图形验证码的答案（或其 MD5）被写入客户端可读的 Cookie/响应头/参数中（如 `_captcha_bankcoas_key`）。
- 验证码为低熵（6 位纯数字或短数字/字母组合），其 MD5（或同类无盐哈希）能在在线反查库命中。
- 服务端校验时信任客户端提交的验证码与 Cookie 中的哈希比对。
- 下游为可被验证码保护的高频接口（发短信、登录、重置密码等）。

## 利用步骤

1. 触发图形验证码请求（原文 `GET /.../captcha.htm`），抓包看响应头，找到 `Set-Cookie: _captcha_bankcoas_key=...`。
2. 对 Cookie 值做 base64 解码，按 `#` 分段；取最后一段再做 base64 解码，得到 32 位 MD5。
3. 把该 MD5 输入在线 MD5 反查/解密站（或自建 6 位数字彩虹表/`hashcat` 掩码 `?d?d?d?d?d?d`），还原出验证码明文。
4. 将明文验证码与对应 Cookie 一起提交给后续接口（如获取短信验证码），即可通过图形验证码校验。
5. 每次取新验证码重复步骤 1-4（或写脚本自动解析+查表），连续请求下游接口完成短信轰炸/爆破等。

## PoC

```text
Set-Cookie: _captcha_bankcoas_key=ZTI5ZTVhNjA4NWY0YjNjNDJhNDE0MjdkNzFjODQxMjUjMTU1MzA0OTI1OTQ3MSM2MDQ4MDAjTWprM1lqUTNNV0V3TjJZelpXRm1aVFUzWXpBeE5tRmxPR0kxTnpabE56ST0=; Version=1; Max-Age=604800; Path=/; HttpOnly
```

```text
base64_decode(cookie) = e29e5a6085f4b3c42a41427d71c84125#1553049259471#604800#Mjk3YjQ3MWEwN2YzZWFmZTU3YzAxNmFlOGI1NzZlNzI=
base64_decode(最后一段)  = 297b471a07f3eafe57c016ae8b576e72
MD5 在线反查(297b471a07f3eafe57c016ae8b576e72) = 559467   # 与验证码图片内容一致
```

## 变体与关联

- 变体：若哈希带盐/带 key，同样可从 Cookie 结构或前端 JS 中找盐；若哈希为 SHA1 等，低熵验证码同样可离线/在线反查。
- 变体：验证码答案明文回显类（[[web-generic-auth-image-captcha-answer-response-echo]]）、参数可控类（[[web-generic-auth-captcha-parameter-controlled-universal-code]]）、客户端生成类（[[web-generic-auth-client-generated-captcha-md5-key-signature-forge]]）——本卡是“客户端 Cookie 中存答案的 MD5，靠反查还原”。
- 关联：[[web-generic-auth-captcha-double-md5-jsrpc-yakit-login-bruteforce]]（前端 MD5 参与登录，但那是挑战码不落客户端明文）；[[web-generic-auth-static-captcha-image-pool-md5-lookup]]（用图片 md5 查表，与本卡靠答案 md5 反查不同）。
- 边界：验证码答案哈希加盐且盐保密、验证码高熵（长随机串）、服务端把答案只保存在 session 且不下发哈希时失效。

## 检测与防御

- 验证码答案只存服务端 session/缓存（可存哈希），绝不把答案或其未加盐哈希写进 Cookie 返回客户端。
- 若要端侧状态，使用带密钥的 HMAC 并绑定会话与一次性随机数；验证码校验后立即作废。
- 验证码用高熵（多位字母数字混合）并叠加服务端频控、行为验证；短信接口限制频次。
- 检测：Cookie 中出现形如 `base64(...#...#base64(md5))` 的验证码 key；同一 IP 短时间大量请求验证码与短信接口。
