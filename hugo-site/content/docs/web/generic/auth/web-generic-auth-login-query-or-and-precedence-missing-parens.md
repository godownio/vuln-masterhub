---
id: web-generic-auth-login-query-or-and-precedence-missing-parens
title: 登录查询缺括号：WHERE A OR B AND C AND D 中 OR 分支单独成立，已知用户名+任意密码通过认证（参数化也防不住）
type: scenario
domain: web
path: web/generic/auth
technique: login-query-or-and-precedence-missing-parentheses
tags:
- web
- auth
- login-bypass
- sql
- operator-precedence
- logic-flaw
- oa
- cms
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-14'
verification:
  verified_by: V1199
  verified_at: '2026-12-14T01:02:47+08:00'
  notes: 已对照原文及全部12张图片核对；oa.php路由、action_login渲染login.tpl、check_login缺括号SQL、数据库错误写法返回1行与补括号Empty set对比、admin置ADMIN_AUTH_KEY、登录后会话与后台界面均与卡片一致；原文未给CMS名称与版本，affected_versions未填正确；与密码未加引号的注入型登录绕过卡非同链，append_scenario成立
url: /docs/web/generic/auth/web-generic-auth-login-query-or-and-precedence-missing-parens/
draft: false
kb_aliases:
- 登录逻辑缺陷
- OR/AND 优先级绕过登录
- 密码校验失效
- 括号缺失登录绕过
- OA 任意密码登录
- precedence auth bypass
---

## 一句话结论

当登录查询写成 `SELECT * FROM user WHERE emp_no='<账号>' OR name='<账号>' AND is_del=0 AND password='<md5(密码)>'` 时，SQL 中 `AND` 优先级高于 `OR`，实际语义是「emp_no 等于该账号」**或**「name 等于该账号且未删除且密码正确」；只要 emp_no 命中已知用户名（如 admin），第一个分支单独成立就返回该行，密码根本不参与校验——admin + 任意密码即可登录。这是查询逻辑设计缺陷，不是注入，参数化/转义同样防不住，必须补括号或改查询结构。

## 原理

- **SQL 运算符优先级**：`AND` 高于 `OR`，`A OR B AND C AND D` 被解析为 `A OR (B AND C AND D)`，而不是直觉上的 `(A OR B) AND C AND D`。
- **原始查询**：`emp_no='".$emp_no."' OR name='".$emp_no."' AND is_del='".$is_del."' AND password='".$password."'`。开发者本意是「(账号匹配 emp_no 或 name) 且未删除 且密码正确」，但缺少外层括号。
- **绕过方式**：提交 `emp_no=admin`、`password=<任意值>`，第一个分支 `emp_no='admin'` 为真，整行 admin 记录被返回，`password` 与 `is_del` 条件完全不生效；原文用数据库直接对比验证——错误写法返回 1 行 admin，正确写法 `WHERE ((emp_no='admin') OR (name='admin')) AND (is_del=0) AND (password='...')` 返回 Empty set。
- **认证后续**：`check_login($map)` 返回该行后，登录逻辑把 `id/emp_no/name/dept_id` 等写入 `$_SESSION` 并重定向进入后台；另有 `if ($_POST['emp_no'] == 'admin') { $_SESSION['ADMIN_AUTH_KEY'] = true; }` 在查询前就为 admin 置管理员标记，进一步弱化认证。
- **为什么参数化也防不住**：缺陷在查询语义本身；即使用预编译，`emp_no=? OR name=? AND is_del=? AND password=?` 的优先级问题依旧存在，只能通过补括号/拆查询修复。
- **为什么算高危**：无需任何注入技巧，正常表单提交即可登录；已知/可枚举的管理员用户名即可接管后台。

## 触发条件

- 登录接口把「账号或姓名匹配」与「密码、状态」条件用 `OR`/`AND` 直接串联且缺少括号（常见于 OA/CMS 登录模型层）。
- 攻击者知道一个存在的用户名（admin、工号等），密码任意。
- 验证码未开启或可绕过（本例若开启验证码需先通过验证码校验）。
- 查询结果直接用于建立会话（返回行即视为登录成功）。

## 利用步骤

1. 审计登录模型（如 `check_login()`）：确认 SQL 为 `emp_no='<u>' OR name='<u>' AND is_del=.. AND password=..` 形态、无外层括号。
2. 访问登录页，提交已知用户名（如 admin）与任意密码。
3. 观察响应：成功时返回重定向到后台主页并携带会话；失败时提示账号或密码错误。
4. 进入后台后按权限操作；如需其它账号，把用户名换成对应 emp_no/name 重复。
5. 在数据库侧可用错误/正确两种查询对比确认影响范围。

## PoC

```http
POST /oa.php?c=Public&a=check_login HTTP/1.1
Content-Type: application/x-www-form-urlencoded

emp_no=admin&password=任意错误密码
```

```sql
-- 实际执行（错误设计）：admin 分支单独成立，返回 1 行
SELECT * FROM oa_user WHERE emp_no='admin' OR name='admin' AND is_del=0 AND password='<md5>';
-- 正确设计（返回 Empty set）
SELECT * FROM oa_user WHERE ((emp_no='admin') OR (name='admin')) AND (is_del=0) AND (password='<md5>');
```

说明：原文在 OA 系统实测 admin + 任意错误密码成功进入后台（当前用户显示管理员），数据库对比图显示错误写法返回 1 行、正确写法 Empty set。仅限授权环境。

## 变体与关联

- [[web-generic-sqli-login-password-unquoted-or-bypass]]：同为 AND/OR 优先级问题，但那张卡是密码字段未加引号、通过注入 payload `1'or'a'='a` 绕过；本卡无需注入，查询本身缺少括号，密码条件被 OR 分支短路。
- [[web-generic-auth-admin-backdoor-password-skip]]：admin 固定口令后门，与本卡「admin 任意密码」表现相似但成因不同。
- [[web-generic-sqli-thinkphp32-where-array-operator-unanchored-injection]]：查询条件拼接/优先级相关的另一类问题。
- 变体：`name` 分支同样可绕过（用户名命中 name 字段时）；若代码对 admin 单独置 `ADMIN_AUTH_KEY`，还会放大为管理员会话；多条件 OR 串联的找回密码/工单查询也可能存在同类缺陷。
- 边界：补括号、拆成两次查询、或按「先查用户再比对密码哈希」实现后失效；验证码开启时需先过验证码。

## 检测与防御

- **修复**：所有 OR/AND 混合条件加括号（`((emp_no=?) OR (name=?)) AND is_del=? AND password=?`）；或先按用户名取记录再在应用层比对密码哈希；管理员标记必须在认证成功后设置。
- **加固**：登录失败统一提示、限速与验证码；参数化查询（同时消除注入面）。
- **检测**：代码审计中搜索 `OR` 与 `AND` 混用且无括号的查询；登录日志中同一账号高频失败后成功、密码明显错误的成功登录；后台登录来源异常。
