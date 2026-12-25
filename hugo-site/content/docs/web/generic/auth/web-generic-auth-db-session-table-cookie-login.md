---
id: web-generic-auth-db-session-table-cookie-login
title: SQL 注入拖出 session 表后复用高权限用户 session 值作 Cookie：无需口令直接登录后台
type: scenario
domain: web
path: web/generic/auth
technique: db-session-table-value-cookie-login
tags:
- web
- auth
- sqli
- session
- cookie
- session-hijack
- account-takeover
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1264
  verified_at: '2026-12-14T18:29:05+08:00'
  notes: 已对照原文核对：session_tbl 三列 id/user_id/session、user_tbl 高权限用户 session 值填入 Cookie 登录成功，与原文描述一致；原文未展示具体 Cookie 名与请求，confidence medium 合理；未给版本，已 clear
url: /docs/web/generic/auth/web-generic-auth-db-session-table-cookie-login/
draft: false
kb_aliases:
- session 表拖库登录
- session 值复用
- Cookie 会话劫持
- 数据库会话表认证绕过
- 拖库登录后台
---

## 一句话结论

SQL 注入拖库后发现应用把会话直接存在数据库 `session_tbl`（列 `id`/`user_id`/`session`）中，且服务端只按 Cookie 里的 session 值查表认定身份；攻击者在 `user_tbl` 中找到高权限用户的 `user_id`，取出其在 `session_tbl` 中对应的 `session` 值填入 Cookie，即可在没有口令的情况下以该用户身份登录后台。

## 原理

- **会话存储**：不少 PHP/自研应用把 session 写入数据库表（如 `session_tbl(id, user_id, session)`），服务端用客户端 Cookie 中的 session 标识查表得到 `user_id`，再加载用户权限。
- **拖库获得会话**：SQL 注入可读全库，`session_tbl` 中的 `session` 值就是有效会话标识；`user_tbl` 中的高权限用户（如管理员）的 `user_id` 可用于关联。
- **直接复用**：把高权限用户的 `session` 值作为 Cookie（原文称“会话名称”）提交，服务端查表命中该会话，认为请求来自对应高权限用户，完成登录；整个过程不需要知道密码，也不需要破解 MD5 口令哈希。
- **为什么成立**：session 标识是 bearer 凭证，谁持有谁就能用；数据库中的明文会话值被 SQL 注入读出后，等同于会话被窃取。服务端没有把会话与 IP/UA 等额外因素绑定，也没有在会话表泄露后使其失效。
- **危害**：直接接管高权限账号，进入上传/管理等功能；本例随后利用后台文件上传拿到 RCE。

## 触发条件

- 存在 SQL 注入（或其他可读库的漏洞）能读取 `session_tbl` 等会话表。
- 应用把会话标识明文存库，且仅凭 Cookie 中的会话值认证（无签名、无二次绑定）。
- 会话表中存在高权限用户的有效会话（管理员在线或长期会话）。
- 攻击者能设置目标站点的 Cookie 并访问后台。

## 利用步骤

1. 通过 SQL 注入枚举数据库，定位 `session_tbl`（或类似 `sessions`/`user_session` 表）及列 `id`、`user_id`、`session`。
2. 在 `user_tbl` 中查找高权限用户（如 `level`/`role` 最大的用户），记下其 `user_id`。
3. 在 `session_tbl` 中按 `user_id` 查出对应的 `session` 值。
4. 把该 `session` 值按应用要求写入 Cookie（cookie 名按实际，如 `PHPSESSID`/`session`/`sessid`），访问后台页面。
5. 若会话过期，可尝试其他高权限用户的会话，或等待/触发管理员重新登录后再次拖取。
6. 登录后继续测试上传、模板、用户管理等功能，扩大控制。

## PoC

```http
GET /admin/index.php HTTP/1.1
Host: target
Cookie: <session_cookie_name>=<从 session_tbl 取到的高权限用户 session 值>
```

```sql
-- 拖库查询示意
SELECT user_id, session FROM session_tbl;
SELECT id, username, level FROM user_tbl ORDER BY level DESC;
```

说明：原文在 sqlmap 拖出 `redacted_db` 后，从 `user_tbl` 找到高权限用户、从 `session_tbl` 取出 session 值，将其作为会话 Cookie 成功登录（原文未展示具体 Cookie 名与请求，卡片按描述整理，confidence medium）；本 worker 未复跑。

## 变体与关联

- 变体：会话表列名可能是 `sess_id`/`session_id`/`data`；会话值可能是 PHP 序列化串或 base64，直接作为 Cookie 或解码后使用。
- 变体：若会话值与 `user_id` 绑定不严，可枚举/替换为其他用户；若会话表存明文密码或 token，也可直接用于登录接口。
- 关联：[[web-generic-sqli-php-undefined-index-ver-param-discovery]]（本链的 SQL 注入入口）；[[web-generic-auth-cookie-login-response-splice-username-cookie]]（另一种 Cookie 身份伪造）；[[web-generic-auth-mkcms-cookie-credential-db-compare]]（Cookie 与数据库凭据比对）。
- 边界：会话值加密/签名且密钥不在库中、会话与 IP/UA 强绑定、会话短期过期且管理员不在线、或会话表不可读时失效。

## 检测与防御

- 检测：同一 session 值从不同 IP/UA 使用；后台出现异常登录但无对应登录成功日志；数据库中会话表被大量 SELECT（SQL 注入特征）。
- 防御：会话标识使用高强度随机值并加密/签名；会话与设备/IP/UA 绑定并设置合理过期；会话表敏感列加密存储；修复 SQL 注入，数据库账号最小权限（禁止读取其他库/表）。
- 加固：管理员操作二次认证；会话异常时强制下线；对拖库行为做数据库审计与告警。
