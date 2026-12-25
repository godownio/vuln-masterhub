---
id: web-generic-auth-cookie-comexe-ras-admin-cookie-auth-bypass
title: 科迈 RAS 4.0 Cookie 认证绕过：设置 RAS_Admin_UserInfo_UserName=admin 即可以管理员身份访问后台
type: scenario
domain: web
path: web/generic/auth/cookie
technique: comexe-ras-admin-cookie-trust-bypass
tags:
- php
- cookie
- auth-bypass
- comexe
- session
- privilege
cve: []
severity: critical
confidence: high
affected_versions: 科迈 RAS 4.0（原文审计版本）
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V898
  verified_at: '2026-11-17T10:22:36+08:00'
  notes: 已对照原文与截图核对：图08 公共鉴权代码仅判断 [RAS_Admin_UserInfo_UserName] 存在且非空即 AdminLoginStatus=true，否则 302 CmxLogin.php；图09 Burp 添加 Cookie 后 /Server/CmxUser.php?pgid=UserList 返回用户列表（admin、UserID 36、usingKey 不绑定等），与卡片一致。将 CmxCommon.php 文件名改为推测表述（截图未标文件名）。affected_versions 保留 RAS 4.0（原文审计版本）。dedup 判 new（唯一 related 为通用无签名 Cookie 风险卡，非具体产品链）。
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-comexe-ras-admin-cookie-auth-bypass/
draft: false
kb_aliases:
- RAS_Admin_UserInfo_UserName
- 科迈 RAS 越权
- Cookie 伪造管理员
- CmxCommon.php 登录判断
- 科迈后台越权
---

## 一句话结论

科迈 RAS 4.0 的后台登录判断只检查 Cookie 中 `RAS_Admin_UserInfo_UserName` 是否存在且非空，不校验签名/会话：攻击者给任意请求添加 `Cookie: RAS_Admin_UserInfo_UserName=admin` 即被当作管理员，可直接调用后台功能（如用户列表 `/Server/CmxUser.php?pgid=UserList`）。

## 原理

- 公共鉴权代码（原文图08，未标注文件名，按调用位置推测为 `Server/CmxCommon.php`）逻辑：先取 `strtolower($_SERVER['SCRIPT_FILENAME'])`，若文件名不包含 `cmxlogin.php`（即不是登录页），则检查 `$_COOKIE["RAS_Admin_UserInfo_UserName"]`：
  - 未设置或为空：`AdminLoginStatus=false` 并 302 跳回 `/Server/CmxLogin.php`；
  - 存在且非空：`AdminLoginStatus=true`。
- 判断只看「Cookie 字段存在且非空」，字段值（用户名）直接来自客户端且没有任何签名、HMAC、服务端会话绑定或权限查询——把值改成 `admin` 即冒充管理员。
- 该判断位于公共 include 中，所有后台 PHP 接口都继承此信任模型，因此一个 Cookie 即可横向到全部后台功能（用户管理、密码修改等）。
- 该问题与注入/硬编码密码独立：即使不知道任何账号密码，仅凭 Cookie 值即可进入后台。

## 触发条件

- 科迈 RAS 4.0，后台 `Server/*.php` 接口可访问。
- 目标未额外部署会校验 Cookie 合法性的反向代理/WAF。
- 攻击者能自定义 HTTP 请求头（任意客户端均可）。

## 利用步骤

1. 访问任意后台页面（如 `Server/CmxUser.php?pgid=UserList`），观察是否被重定向到 `CmxLogin.php`。
2. 在请求头添加 `Cookie: RAS_Admin_UserInfo_UserName=admin`。
3. 重新请求同一页面，响应直接返回后台数据（如用户列表、账户信息），说明越权成功。
4. 以管理员身份继续调用其它后台功能（结合已知注入点或用户管理功能扩大影响）。

## PoC

```http
GET /Server/CmxUser.php?pgid=UserList HTTP/1.1
Host: target:8088
Cookie: RAS_Admin_UserInfo_UserName=admin
```

预期：响应返回用户管理列表（原文截图中可见 admin 等用户与 eKey 绑定、认证类型、机器绑定、时间限制等字段），而非跳转登录页。

## 变体与关联

- 同产品其它入口：硬编码管理员密码见 [[web-php-framework-comexe-ras4-hardcoded-admin-password]]；`Server/*.php` 多处 SQL 注入（可在后台功能内进一步利用）见 [[web-generic-sqli-comexe-ras-server-php-outfile-webshell]]。
- 泛化：任何把「Cookie 是否存在某字段」当作登录态的旧式 PHP 系统都可尝试同类伪造；测试时优先观察响应中的 302 登录跳转差异。

## 检测与防御

- 检测：请求中出现 `RAS_Admin_UserInfo_UserName` 且来源 IP/会话无正常登录轨迹；短时间大量后台接口 200 响应而登录接口无记录。
- 防御：服务端会话（Session）保存登录态并校验；Cookie 加签名/加密并与服务端会话绑定；鉴权逻辑改为白名单 + 角色校验，不能只看字段存在；升级厂商修复版本。
