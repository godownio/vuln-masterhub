---
id: web-generic-jwt-logged-in-page-secret-disclosure-admin-token-forgery
title: 登录后页面明文回显 JWT 签名密钥：普通账号拿到 SECRET 后在 jwt.io 改 payload 为 username=admin 重签 auth cookie 即管理员
type: scenario
domain: web
path: web/generic/jwt
technique: logged-in-page-secret-disclosure-hs256-admin-token-forgery
tags:
- jwt
- hs256
- secret-leak
- token-forgery
- auth-bypass
- privilege-escalation
- web
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1437
  verified_at: '2026-12-20T19:31:51+08:00'
  notes: 已对照原文与截图核对：登录 Set-Cookie auth=HS256 JWT、欢迎页明文回显 SECRET、改 username=admin 重签后首页回显 admin 与 flag 均与截图一致；secret 与 flag 已占位；与既有 payload.secret OAuth2 卡的差异（泄露位置/入口/伪造字段/传递方式）成立；未实际复现
url: /docs/web/generic/jwt/web-generic-jwt-logged-in-page-secret-disclosure-admin-token-forgery/
draft: false
kb_aliases:
- JWT 密钥页面泄露
- 登录后回显 secret key
- 伪造 admin JWT
- auth cookie HS256 重签
- jwt.io 重签 token
- JWT 密钥泄露提权
---

## 一句话结论

登录接口把 HS256 JWT 放进 `auth` cookie（payload 为 `{"username":"test"}`），而登录成功后的欢迎页/个人页把用于签名的密钥明文回显给了当前用户（原文文案 `... i will give u my SECRET:<secret>`）。任何注册用户拿到 secret 后，把 payload 改成 `{"username":"admin"}` 用该密钥重签（jwt.io 或任意 JWT 库），替换 `auth` cookie 即被当作管理员，响应直接给出 flag。

## 原理

- 登录响应的 `Set-Cookie` 里是 `auth=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VybmFtZSI6InRlc3QifQ.<sig>`：header 为 `{"alg":"HS256","typ":"JWT"}`，payload 只有 `username` 一个声明。
- 普通用户登录后，欢迎页把签名密钥直接告诉了访问者（原文：`Welcome back test user, although i can't give u flag, but i will give u my SECRET:<secret>`）。
- HS256 是 HMAC 对称签名：知道 secret 的人可以对任意 header.payload 重算合法签名。把 payload 改成 `{"username":"admin"}` 用同一 secret 重签，服务端验签通过且信任 payload 里的 `username`，就把请求当成 admin。
- 原文用 jwt.io 填 secret 生成 admin token（`eyJ...eyJ1c2VybmFtZSI6ImFkbWluIn0.<sig>`），替换 `auth` cookie 访问首页，响应变成 `Welcome back admin, here is your flag{...}`。
- 根因：JWT 的安全性完全依赖密钥保密，而应用把 secret 当作欢迎语的一部分泄露给了低权限用户；同时授权只读 payload.username，不查库复核身份。

## 触发条件

- 应用使用 HS256/HS384/HS512 等对称算法签发 JWT（cookie 名如 `auth` 等）；
- 签名密钥以任何形式泄露给已登录的普通用户（页面回显、欢迎语、错误信息、调试接口等）；
- 授权判定信任 JWT payload 中的身份声明（username/role 等），没有额外查库校验；
- 能自行注册或获得一个普通账号。

## 利用步骤

1. 注册/登录普通账号，抓登录响应，见到 `Set-Cookie: auth=<JWT>`。
2. Base64URL 解码：header 为 HS256，payload 为 `{"username":"test"}`。
3. 浏览登录后的页面，在欢迎语里找到明文密钥（`... my SECRET:<secret>`）。
4. 打开 jwt.io（或本地 JWT 库）：把 payload 改为 `{"username":"admin"}`，VERIFY SIGNATURE 处填入该 secret，得到重签后的 token。
5. 把请求里的 `auth` cookie 替换为新 token 重放首页，响应返回 flag。

## PoC

```text
# 1) 登录（原文形态）：username=test&password=test
#    响应 Set-Cookie: auth=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VybmFtZSI6InRlc3QifQ.<sig>
# 2) 登录后欢迎页回显：
#    Welcome back test user, ... i will give u my SECRET:<SECRET>
# 3) jwt.io：payload 改为 {"username":"admin"}，密钥填 <SECRET>，得到新 token
# 4) 用新 cookie 访问首页
GET / HTTP/1.1
Host: target
Cookie: auth=<forged HS256 JWT: {"username":"admin"}>
```

```python
import jwt
secret = "<登录后页面回显的 SECRET>"
print(jwt.encode({"username": "admin"}, secret, algorithm="HS256"))
```

```text
# 响应：Welcome back admin, here is your flag{...}
```

## 变体与关联

- 变体：密钥回显位置可能在调试页、错误信息、`/api/me`、HTML 注释或响应头；算法为 HS384/HS512 时用对应算法重签；cookie 名也可能换成 `token`、`Authorization: Bearer` 等。
- 关联：[[web-generic-jwt-weak-hmac-key-bruteforce]]（密钥弱 → 离线爆破，无需泄露）、[[web-generic-jwt-payload-secret-claim-hs256-key-forge-admin]]（密钥藏在 JWT payload 的 secret 字段里）、[[web-generic-jwt-example-config-hardcoded-secret]]（示例配置硬编码密钥）、[[web-generic-jwt-alg-none-bypass]]（服务端不验签）。
- 边界：非对称算法（RS256/ES256）无法用泄露的公钥签 token；服务端除验签外还查库或校验其它字段，或密钥泄露的是公钥而非 HS 密钥时，本手法不成立。

## 检测与防御

- 防御：绝不在页面/响应中返回签名密钥；密钥只存服务端或 KMS；用 `secrets.token_hex(32)` 级随机密钥并定期轮换；授权判定除 JWT 外复核用户真实状态；改用 RS256/ES256。
- 检测：响应体中出现高熵随机串且能验证 JWT 签名；低权限账号 token 的 `username/role` 与签发时不一致、同一会话出现与账号不符的 admin token。
