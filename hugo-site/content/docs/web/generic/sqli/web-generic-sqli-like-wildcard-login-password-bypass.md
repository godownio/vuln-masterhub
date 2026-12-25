---
id: web-generic-sqli-like-wildcard-login-password-bypass
title: 登录校验把密码交给 SQL LIKE 模式匹配：password=% 通配符直通后台
type: scenario
domain: web
path: web/generic/sqli
technique: like-wildcard-login-password-bypass
tags:
- sqli
- like
- wildcard
- login
- auth-bypass
- pattern-matching
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1182
  verified_at: '2026-12-13T19:24:35+08:00'
  notes: 已对照原文与全部 17 张图片核对：img02 源码注释提示登录模块模糊匹配、password=% 通配符语义成立；img03 Dashboard 显示账号 a（原文正文写作 username=admin&password=%，卡片按“已知存在的用户名+%”通用表述并保留原文 PoC）。LIKE 语义绕过、参数化不能防模式匹配、%/_ 转义与 ESCAPE 修复边界表述正确；未设 affected_versions（通用应用缺陷）。
url: /docs/web/generic/sqli/web-generic-sqli-like-wildcard-login-password-bypass/
draft: false
kb_aliases:
- LIKE 通配符登录绕过
- 模糊匹配登录
- password=%
- 百分号万能密码
- like 模式匹配认证绕过
---

## 一句话结论

当登录接口把用户提交的密码（或用户名）直接用 SQL `LIKE` 做模糊匹配而不是等值比较时，提交 `password=%` 即可让 `LIKE '%'` 匹配任意密码，在不知道密码的情况下以 `admin` 等已知账号身份登录；载荷不闭合引号、不改变 SQL 结构。

## 原理

- **LIKE 的模式语义**：`%` 匹配任意长度（含空）字符串，`_` 匹配任意单字符。若后端执行 `... WHERE username = ? AND password LIKE ?`（或 `password LIKE '%<input>%'`）并传入 `%`，该条件对任意密码恒真。
- **与 `=` 的区别**：`'abc' = '%'` 为假，`'abc' LIKE '%'` 为真。参数化查询或转义单引号并不能阻止本问题——载荷不改变 SQL 结构，只改变 LIKE 的模式语义；转义 `%`/`_` 或加 `ESCAPE` 才是修复点。
- **用户名字段同理**：`username=adm%&password=%` 可匹配到 admin 行；若仅密码走 LIKE，用一个已存在的用户名即可。
- **成立前提**：开发者误用 LIKE/`ILIKE` 做登录校验（例如复制搜索逻辑、实现“模糊匹配登录”），且未转义 `%`/`_`；数据库为使用 `%`/`_` 作为 LIKE 元字符的 MySQL/PostgreSQL/SQLite 等（SQL Server 另有 `[`、`]`、`^`，Oracle 用 `%`、`_`）。

## 触发条件

- 登录 SQL 中密码或用户名的比较使用 LIKE（源码注释、错误消息或行为差异可佐证）。
- 已知一个存在的用户名（admin 等默认账号或可枚举）。
- 输入未对 `%`/`_` 做转义且无 `ESCAPE` 子句；引号转义/参数化不构成防护。
- 登录成功后进入后台或返回该账号的会话。

## 利用步骤

1. 观察登录行为：页面 hints（如源码注释“登录模块使用了模糊匹配”）、统一错误消息或响应差异提示 LIKE 比较。
2. 提交 `username=admin&password=%`；返回会话或跳转后台即绕过成功。
3. 若密码外层包了固定模式（`LIKE '%'+input+'%'`），`%` 仍然恒真；若用户名也走 LIKE，可用 `username=adm%`。
4. 登录后访问后台功能继续利用（如文件上传，见关联卡）。

## PoC

```http
POST /login HTTP/1.1
Content-Type: application/x-www-form-urlencoded

username=admin&password=%
```

对应 SQL 语义（形态取决于实现）：

```sql
SELECT * FROM users WHERE username = 'admin' AND password LIKE '%';
```

## 变体与关联

- 变体：`_` 匹配单字符，可用于探测长度；`adm%`、`%admin%` 可匹配/枚举用户名；`ILIKE` 与大小写不敏感比较同理；`REGEXP`/`RLIKE` 也受模式元字符影响。
- 关联：[[web-generic-sqli-like-wildcard-metacharacter-data-exposure]]（同一根因——LIKE 通配符未转义，但场景是搜索接口全表泄露）；[[web-generic-sqli-like-clause-append-search]]（引号闭合型 LIKE 拼接注入，与本卡“仅语义绕过、无结构注入”不同）。
- 后续：登录后台后的文件上传链见 [[web-generic-file-upload-htaccess-handler-override]]。

## 检测与防御

- **修复**：密码校验必须等值比较（`=`、哈希后比对、`password_verify`），禁止 LIKE；用户名的模糊搜索与认证逻辑分离。
- **必须用 LIKE 时**：对 `%`、`_` 与转义符本身转义并加 `ESCAPE` 子句；参数化只能防结构注入，不能防语义匹配。
- **检测**：登录参数中出现单独的 `%`/`_`/`%_%`；同一账号密码字段为短通配符仍登录成功的日志；审计源码中登录 SQL 出现 `LIKE`。
