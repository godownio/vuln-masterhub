---
id: web-generic-auth-idor-user-detail-auth-param-patch-password-takeover
title: 用户详情接口 IDOR 泄露 auth 参数（十六进制用户 ID）→ PATCH /api/users/{id} 同时篡改 userid 与 auth 重置受害者密码
type: scenario
domain: web
path: web/generic/auth
technique: idor-user-detail-auth-param-patch-password-takeover
tags:
- web
- auth
- idor
- bola
- password-change
- account-takeover
- api
- json-api
- jwt
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1344
  verified_at: '2026-12-17T04:34:29+08:00'
  notes: '已对照原文全文与11张截图核对：事例4 GET /api/users/{id} IDOR 返回 JSON:API 用户详情（含 attributes.auth 等字段，brandId 1601、Authorization: Bearer、200 OK）、PATCH /api/users/{id} 同时替换 userid 与 auth 后 200 OK（attributes 含 modify-user/auth 回显）、auth 填错报“userid 的重复键：xxxx 存在”均与原文/截图一致；未复跑。'
url: /docs/web/generic/auth/web-generic-auth-idor-user-detail-auth-param-patch-password-takeover/
draft: false
kb_aliases:
- auth 参数越权改密
- 用户详情 IDOR 泄露 auth
- JSON:API PATCH users 改密
- 十六进制用户 ID auth 参数
- 部分更新 PATCH 密码重置
- Broken Access Control 改密
---

## 一句话结论

改密接口 `PATCH /api/users/{id}` 除了新密码外还要求一个与用户绑定的关键 `auth` 参数（十六进制用户 ID，登录后用于生成 JWT/Cookie 等），而 `GET /api/users/{id}` 存在访问控制失效：把路径里的 userid 从自己的 7777 改成受害者的 9991 就能读到对方资料及 `attributes.auth`。拿到受害者的 `auth` 后，在自己发起的改密 PATCH 请求里同时把 userid 换成受害者、`auth` 换成受害者值，即可 200 OK 重置受害者密码并接管账号；`auth` 填错时服务端暴露 `userid 的重复键：xxxx 存在` 之类的错误可用于判定。

## 原理

- **关键参数藏在可 IDOR 读取的用户详情里**：改密时除 `password` 外还要提交 `auth`，该值与用户一一对应（原文描述为用于创建 JWT 令牌、Cookie 和登录后收到其他关键字段的十六进制用户 ID）。只要有人能读到别人的用户详情，这个“校验因子”就不再是秘密。
- **GET 访问控制失效（BOLA/IDOR）**：`GET /api/users/<id>` 只校验 Authorization Bearer 已登录，不校验路径 id 是否等于令牌用户；响应是 JSON:API 结构 `{"data":{"type":"users","id":"...","attributes":{"auth":"...","email":"...","first-name":"...","last-name":"...","unsubscribed":...}}}`，直接带出 `auth`。
- **PATCH 接口信任客户端目标与 auth**：密码更新走 `PATCH /api/users/<id>`（部分更新），body 同样是 JSON:API 封装 `{"data":{"id":"...","attributes":{...,"password":"...","auth":"..."}}}`；服务端不比对路径/body 的 id 与会话用户，也不要求旧密码，只校验 `auth` 是否与目标用户匹配 → 同时替换 userid 与 auth 后通过校验，把受害者密码改掉。
- **auth 错误的报错**：提交错误 auth 时返回 `userid 的重复键：xxxx 存在` 类错误提示，说明 auth 校验与目标 userid 绑定，可用来确认参数含义。
- **JWT 无算法伪造的辅助**：原文提到多处使用 JWT 且可用 alg:none 伪造令牌，从而以任意用户身份调用 API 获取有效用户数据，使链路更易成功（JWT alg none 本身已有独立卡片）。

## 触发条件

- 攻击者拥有任意可登录账号（Bearer JWT/Cookie 会话）；
- `GET /api/users/{id}` 允许路径 id 替换为他人且返回包含 `auth` 等敏感字段的用户详情（访问控制失效）；
- 改密 `PATCH /api/users/{id}` 接受客户端提交的 userid 与 `auth` 参数，不校验会话归属、不要求旧密码；
- 目标 user id 可枚举/可猜测（原文为 4 位数字，如 7777 → 9991）或可从其他接口获得；
- 辅助条件：JWT 可 alg:none 伪造，可绕过部分只认令牌负载的 API 校验。

## 利用步骤

1. 登录任意账号，用授权头（Authorization: Bearer &lt;token&gt;）发送 `GET /api/users/7777`（自己的 id），记录自己响应里的 `attributes.auth`。
2. 把路径里的 userid 改成受害者 id（如 9991）重放，确认响应 200 且返回受害者资料与 `attributes.auth`——复制受害者 `auth`。
3. 进入“修改密码/个人资料”页面，输入新密码与确认密码，提交时拦截 `PATCH /api/users/<id>` 请求（注意方法是 PATCH，用于部分修改）。
4. 将路径/JSON body 中的 id 改为受害者 userid，把 body 里的 `auth` 从自己的值替换为受害者的 `auth`，`password` 填攻击者指定的新密码。
5. 发送请求，响应 HTTP/1.1 200 OK 且 `attributes` 中出现 `modify-user`/`auth` 等回显即成功；用受害者账号 + 新密码登录验证。
6. 记录请求与响应；测试完成后联系厂商恢复账号。

## PoC

```http
### 第 1 部分：IDOR 读取受害者用户详情，拿到 attributes.auth
GET /api/users/9991 HTTP/1.1
Host: api.target.example
Authorization: Bearer <own-jwt>
Accept: application/json
brandId: 1601

# 响应 200：
# {"data":{"type":"users","id":"9991","attributes":{
#   "auth":"<victim-hex-userid-auth>","email":"victim@corp.example",
#   "first-name":"...","last-name":"...","unsubscribed":false, ...}}}
```

```http
### 第 2 部分：PATCH 改密，同时替换 userid 与 auth
PATCH /api/users/9991 HTTP/1.1
Host: api.target.example
Authorization: Bearer <own-jwt>
Content-Type: application/json; charset=utf-8
Accept: application/json
brandId: 1601

{"data":{"id":"9991","attributes":{
  "email":"victim@corp.example",
  "first-name":"...",
  "last-name":"...",
  "image":"...",
  "password":"NewPass@123",
  "auth":"<victim-hex-userid-auth>"
}}}

# 响应 HTTP/1.1 200 OK：
# {"data":{"type":"users","id":"9991","attributes":{"modify-user":...,"auth":"<...>"}}}
```

## 变体与关联

- 关联：[[web-generic-auth-authenticated-change-password-idor]]（登录后改密接口 userid/username 可控的核心场景；本卡多出 `auth` 参数与“从 GET 用户详情 IDOR 窃取 auth”这一步）。
- 关联：[[web-generic-auth-profile-update-idor-email-change-reset-takeover]]、[[web-generic-auth-gin-body-userid-bola-horizontal-idor]]（body 中的 id/userid 决定操作对象的同类 BOLA）。
- 关联：[[web-generic-auth-idor-current-path-replacement-sibling-crud]]（把 current 换成数字 ID、切换 PATCH/PUT 方法探索接口的通用思路）。
- 关联：[[web-generic-jwt-alg-none-bypass]]（原文提到的 JWT 无算法伪造，可辅助以任意身份调 API）。
- 变体：`auth` 也可能来自 JSON:API 的 relationships、JWT payload 或登录响应；凡是“改密必须携带且可从其他接口读到”的校验因子都应重点检查。
- 变体：PATCH 部分更新可只改 password 字段而保留其他属性，避免触发邮箱/姓名字段的校验。
- 边界：若 GET 用户详情校验归属、PATCH 从会话取目标用户且 auth 每次会话/请求随机（如 HMAC 挑战），则该链不成立。

## 检测与防御

- 防御：所有 `/api/users/{id}` 读写接口都校验路径/body 的 id == 会话用户（对象级授权），管理员访问走独立权限；改密要求旧密码或重新认证，不允许只凭 `auth` 参数。
- 防御：不要把用户 ID 的可预测派生值当作认证凭据；若必须使用每用户 secret，应使用高熵随机值且不可通过读接口返回，绝不放在用户详情里。
- 防御：JWT 校验固定算法白名单（拒绝 none），校验 exp/iss/aud；改密后强制会话失效并邮件通知。
- 检测：同一令牌访问 `GET /api/users/{其他 id}` 返回 200；同一会话的改密 PATCH 中 userid 与会话用户不一致；PATCH 请求携带 `auth` 且与账号不匹配（`重复键` 类报错）；密码修改后立即成功登录。
- 检测：对用户详情接口响应做敏感字段审计（`auth`、hashkey、password-hash 等不应下发）；加入回归用例“用 A 的令牌读/改 B 的 users/{id}”。
