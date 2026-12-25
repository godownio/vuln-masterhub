---
id: web-generic-auth-admin-role-header-hardcoded-secret
title: 后台路由用客户端 X-User-Role 头加硬编码 X-Secret 判定管理员：任意登录用户伪造头即可越权
type: scenario
domain: web
path: web/generic/auth
technique: admin-role-header-hardcoded-secret-trust
tags:
- auth-bypass
- header
- role
- hardcoded-secret
- code-audit
- flask
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1048
  verified_at: '2026-12-10T16:39:53+08:00'
  notes: '已对照原文全文与全部6张图片核对：注册登录后以 X-User-Role: admin + 源码硬编码 X-Secret 调用 /admin/model_ports 与 /admin/raw_ask 均返回200（图04/05），任意低权账号伪造身份头越权成立；卡片内容与原文一致且场景原子化，无来源/作者/URL字段，未含真实密钥常量；原文无受影响版本声明，未填 affected_versions；主链端口劫持→Redis SET 投毒→format globals 已由既有卡 web-python-ssti-redis-prompt-cache-poison-format-globals 覆盖，合并判断成立。'
url: /docs/web/generic/auth/web-generic-auth-admin-role-header-hardcoded-secret/
draft: false
kb_aliases:
- X-User-Role 请求头越权
- X-Secret 硬编码密钥
- 角色取自请求头
- 登录后伪造管理员头
---

## 一句话结论

后台接口的访问条件写成“会话中有用户 + 请求头 `X-User-Role` 等于 admin + 请求头 `X-Secret` 等于源码中的常量”，而角色与密钥都来自客户端可控输入；任意注册登录的用户只要补上这两个头（密钥从泄露源码获得），即可调用全部后台接口，鉴权形同虚设。

## 原理

- 角色判定直接读取 `request.headers.get("X-User-Role")`，没有与会话中服务端保存的角色做交叉验证，请求头是攻击者可任意书写的输入。
- 第二道门槛是常量比较：`X-Secret` 被硬编码在源码/配置中，源码泄露、固件/镜像逆向或赛事给源码时即可获知；常量不随用户、时间变化，无法撤销。
- 会话检查只验证是否登录，不验证权限等级；注册功能开放时，攻击者自建账号即可满足第一个条件。
- 同源展示函数也信任 `X-User-Role`（如 whoami 拼接 `user:role`），说明“身份信息来自请求头”是系统性的设计缺陷。
- 正确边界：授权必须基于服务端会话/令牌中签发的角色，密钥必须服务端随机生成、可轮换，不能以客户端头作为权限判定依据。

## 触发条件

- 后台路由存在，且其鉴权逻辑为“会话存在 + 角色头 + 硬编码密钥”组合。
- 注册/登录开放，或攻击者已有任意低权账号。
- 硬编码密钥可获取（源码泄露、反编译、公开仓库、赛事附件）。
- 网关不剥离/覆写这些自定义头。

## 利用步骤

1. 审计源码定位后台路由及其判断条件，找出硬编码密钥常量。
2. 注册登录普通账号，取得有效会话 Cookie。
3. 在后台请求上附加 `X-User-Role: admin` 与 `X-Secret: <硬编码值>`，携带会话 Cookie。
4. 逐一调用后台接口（端口/配置修改、调试接口等），确认返回 200 与业务数据，再扩展到写操作。

## PoC

```http
POST /admin/model_ports HTTP/1.1
Host: target:8000
Cookie: session=<普通用户会话>
X-User-Role: admin
X-Secret: <源码中的硬编码常量>
Content-Type: application/json

{"model_id": "default", "port": 6379}
```

```text
预期：403 Access denied 变为 200 Update successful，响应 user 字段显示 "<用户名>:admin"。
```

## 变体与关联

- 变体：角色头名不固定（X-Role、X-Is-Admin、X-User-Type），判定可能是字符串相等或包含 admin。
- 变体：密钥放在 Cookie、参数或签名头中，原理相同（客户端可控常量比较）。
- 关联：[[web-generic-auth-header-value-equality-sole-access-gate]]（仅凭请求头字面值放行的隐藏接口）、[[web-generic-auth-hardcoded-token-handlebase-admin-bypass]]（硬编码 token 直接映射 admin）、[[web-python-ssti-redis-prompt-cache-poison-format-globals]]（本文环境下该越权是端口劫持打 Redis 的前置步骤）。
- 边界：角色取自服务端会话、密钥签名绑定用户与时效、网关剥离自定义头时失效。

## 检测与防御

- 检测：同一会话出现与真实角色不符的 `X-User-Role`；普通账号调用后台路径 403 转 200；后台接口响应中出现 `user:admin` 拼接。
- 防御：授权判断一律使用服务端签发的会话/令牌角色；删除硬编码密钥分支；后台接口做独立权限中间件与操作审计；网关层剥离外部传入的身份类请求头。
