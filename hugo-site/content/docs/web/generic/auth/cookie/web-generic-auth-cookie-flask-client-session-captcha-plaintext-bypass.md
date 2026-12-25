---
id: web-generic-auth-cookie-flask-client-session-captcha-plaintext-bypass
title: Flask 客户端 session 仅签名不加密：验证码明文写入 session，解码 session cookie 直接读出验证码绕过图形验证
type: scenario
domain: web
path: web/generic/auth/cookie
technique: flask-client-session-captcha-plaintext-cookie-decode
tags:
- python
- flask
- session
- cookie
- captcha
- client-side-session
- information-disclosure
- auth
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1467
  verified_at: '2026-12-21T10:25:14+08:00'
  notes: 已对照原文 0x02-0x04 与图01-03核对：flask-captcha 生成验证码后把明文写入 session 的 captcha 字段，cookie 为 base64url(zlib(JSON)) 后接时间戳与 HMAC 签名、仅签不加密；访问验证码接口后按 base64url→(zlib)→JSON 解码 cookie 读回验证码即可绕过校验，与原文演示一致；Flask 无版本标记，affected_versions 留空正确；与既有 Flask 密保答案泄露卡同根因但场景与后果不同（验证码绕过 vs 重置密码），并列保留成立。
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-flask-client-session-captcha-plaintext-bypass/
draft: false
kb_aliases:
- Flask session 验证码明文
- 客户端 session 验证码绕过
- 解码 session cookie 读验证码
- flask-captcha session 泄露
- session cookie 读验证码
---

## 一句话结论

Flask 默认客户端 session 只对 Cookie 做 itsdangerous 签名而不加密（`base64url(zlib(JSON)).timestamp.HMAC`），图形验证码实现把验证码明文写进 `session['captcha']` 后随 Set-Cookie 下发；攻击者访问一次验证码生成接口，对 `session` Cookie 按 base64url → (zlib) → JSON 解码即可读出验证码值，从而绕过图形验证码校验（可用于自动化登录/注册与口令爆破）。

## 原理

- Flask 默认 `SESSION_TYPE` 为客户端 Cookie session，`URLSafeTimedSerializer` 先用 json 序列化 session 字典，数据更短时 zlib 压缩（加前导 `.`），再 base64url 编码，最后附时间戳与 HMAC 签名、以 `.` 分隔。签名只防篡改，不提供机密性，payload 谁都能读。
- 常见验证码实现把答案存 session：生成图片时执行 `session['captcha'] = captcha_code`，服务端校验时再取 session 中的值与用户提交比较。
- 该 session 内容经 `Set-Cookie: session=...` 完整交给客户端，攻击者解码即可得到验证码明文（与图片显示一致），再按真实会话提交，验证码判断即被满足。

## 触发条件

- 应用使用 Flask 默认客户端 session，且把验证码答案写入 `session`。
- 攻击者可访问验证码生成接口并获得 `session` Cookie。
- 解码 payload 不需要 secret_key（不验签）。
- 仅用于授权测试与防守研究。

## 利用步骤

1. 访问验证码接口（如 `/captcha`），记录响应 `Set-Cookie` 中的 `session` 值与验证码图片。
2. 取 session 值第一段（去掉时间戳、签名；若首字符为 `.` 则为 zlib 压缩），base64url 解码 → (zlib 解压) → JSON。
3. 读取 `captcha` 字段即验证码明文。
4. 携带同一 session cookie 提交登录/注册请求并填入读出的验证码，绕过图形验证码。

## PoC

```python
import base64, json, zlib
cookie = "<Set-Cookie 中的 session 值>"
payload = cookie.rsplit('.', 2)[0]      # 去掉时间戳与签名
decompress = payload.startswith('.')
if decompress:
    payload = payload[1:]
raw = base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4))
if decompress:
    raw = zlib.decompress(raw)
print(json.loads(raw))                  # {'admin': True, 'captcha': 'xxxx'} 之类
```

## 变体与关联

- 同根问题（Flask session 仅签不加密）的另一后果：session 中存找回密码 token/密保答案导致账号接管，见 [[web-generic-auth-flask-client-session-security-answer-leak]]。
- 伪造 Flask session 需要 secret_key 或弱密钥，属另一类问题；本卡仅读 payload。
- 边界：改用服务端 session（cookie 仅为随机 session id）或验证码不落客户端时失效。

## 检测与防御

- 不要将验证码答案等敏感值写入客户端 session；改用服务端 session 或服务端缓存 + 随机 id 关联。
- Cookie 设 HttpOnly/Secure；验证码一次性且校验后立即作废，并配限速。
- 检测：验证码接口下发的 cookie 可解码出 captcha 字段；同一 session 高频提交。
