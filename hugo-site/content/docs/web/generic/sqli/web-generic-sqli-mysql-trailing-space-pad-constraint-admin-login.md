---
id: web-generic-sqli-mysql-trailing-space-pad-constraint-admin-login
title: MySQL 非二进制字符串比较忽略尾随空格（PAD SPACE）的 SQL 约束攻击：注册 admin+多个空格 账号，登录时 username='admin   ' 与 admin 等价而越权
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-trailing-space-pad-constraint-admin-login-bypass
tags:
- sqli
- mysql
- constraint
- pad-space
- trailing-space
- username
- auth-bypass
- login
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1286
  verified_at: '2026-12-15T04:56:24+08:00'
  notes: 已对照原文与图01/02核对：MySQL 比较忽略尾随空格（select * from student where name='caocao  ' 命中 caocao 行）、注册 admin+多个空格后登录返回管理员标识并显示 flag，与原文 SQL 及描述一致；与 varchar 截断约束攻击卡机制不同非同链。未本机复跑。
url: /docs/web/generic/sqli/web-generic-sqli-mysql-trailing-space-pad-constraint-admin-login/
draft: false
kb_aliases:
- SQL 约束攻击
- MySQL 末尾空格 比较等效
- PAD SPACE 约束攻击
- admin 加空格 注册 越权
- caocao 等于 caocao 尾随空格
- 尾随空格 用户名 绕过
---

## 一句话结论

MySQL 对非二进制字符串（CHAR/VARCHAR 的 PAD SPACE 排序规则）做比较时忽略末尾空格：`select * from student where name = 'caocao  '` 与 `name = 'caocao'` 等价（WHERE 与 INSERT 皆然）。利用这一点做所谓「SQL 约束攻击」：在注册/登录系统里用 `admin` 后面加多个空格作为用户名注册账号（密码自定），登录时后端相当于执行 `select username from users where username='admin   ' AND password='...'`（尾随空格被忽略，等同 `admin`），返回管理员用户名从而越权。

## 原理

- **PAD SPACE 比较语义**：MySQL/MariaDB 非 binary 排序规则（如 utf8_general_ci）比较两个字符串时把较短一方补空格对齐，尾部空格不参与比较，所以 `'lengyi'` 与 `'lengyi '`、`'caocao  '` 与 `'caocao'` 在 WHERE 子句或 INSERT 中都视为相等（原文截图：`select * from student where name = 'caocao  '` 返回 name='caocao' 的行）。
- **应用层与数据库层语义不一致**：应用层（注册查重、登录校验）按原始字符串处理，数据库比较却忽略尾随空格（或反之）；这类“约束/比较语义差异”被统称 SQL 约束攻击。
- **攻击流程（原文）**：注册一个账号
  - 账号：`admin` + 多个空格
  - 密码：`random_pass`
  登录时数据库实际相当于执行 `select username from users where username='admin' AND password='random_pass'`——虽然提交的是自己带空格的用户名，但 MySQL 把 `'admin   '` 等同于 `'admin'`，返回含义上是目标（admin）的用户名，达成越权。
- 与 varchar 截断型约束攻击（超长用户名被截断成 admin）不同，本条靠的是比较阶段忽略尾随空格，而非插入截断。

## 触发条件

- 数据库为 MySQL/MariaDB，用户名字段是 CHAR/VARCHAR 且使用 PAD SPACE 排序规则（默认 utf8_general_ci / utf8mb4_general_ci 等）。
- 注册/登录用 `=` 比较用户名，未对用户名做 trim、长度归一化，也未用 BINARY 比较。
- 允许注册 `admin` + 空格 形式的用户名（长度限制内）。
- 登录成功后按用户名鉴权/回显（用户名等价 admin 即视作 admin）。

## 利用步骤

1. 确认注册登录接口与 username 字段长度限制。
2. 注册：用户名填 `admin` + 多个空格（数量按长度限制），密码自定（如 random_pass）。
3. 用同一带空格用户名 + 密码登录：后端 SQL `... where username='admin   ' AND password='...'` 中尾随空格被 MySQL 忽略，等同于 admin。
4. 拿管理员会话 / 读取 flag（原文截图登录后直接显示 flag）。

## PoC

```text
注册：username = "admin" + " "*N，password = random_pass
登录：username = "admin" + " "*N，password = random_pass
对应 SQL（原文说明）：select username from users where username='admin' AND password='random_pass';
```

```sql
-- 验证 PAD SPACE 语义
select * from student where name = 'caocao  ';
-- 等价于 select * from student where name = 'caocao';
```

## 变体与关联

- **同类约束攻击**：[[web-generic-sqli-mysql-constraint-truncation-admin-overwrite]]（超长用户名截断成 admin 插入覆盖）、[[web-generic-sqli-mysql-latin1-charset-truncation-admin-bypass]]（字符集转换丢尾字节近似 admin）。
- **变体**：UNIQUE 索引在 PAD SPACE 下同样视为相等，可思考重复键/插入覆盖；`IN`、`=`、`LIKE` 行为各不相同。
- **边界**：字段为 BINARY/VARBINARY、列用 NO PAD 排序规则（如 utf8mb4_0900_as_cs）、应用对用户名 trim 或严格长度校验时失效。

## 检测与防御

- 注册/登录前对用户名 trim，拒绝含前导/尾随空白的用户名；用 `WHERE BINARY username = ?` 或二进制排序规则比较。
- 用户名加 UNIQUE 约束并配合预处理语句；鉴权用不可伪造的用户 ID。
- 检测：注册用户名含尾随空格的请求；形如 `admin ` 的重复用户名。
