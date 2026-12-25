---
id: web-generic-sqli-union-salted-hash-universal-password
title: 加盐哈希登录点的 UNION 万能密码：注入同时控制 password 与 encrypt 字段绕过口令校验
type: scenario
domain: web
path: web/generic/sqli
technique: sqli-union-salted-hash-login-bypass
tags:
- web
- sqli
- php
- login-bypass
- union
- salted-hash
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V918
  verified_at: '2026-11-17T18:45:34+08:00'
  notes: 已对照 content.md 与 6 张图核对：登录 check() 的 username 经 safe_html 拼接、password($_POST['password'], $rs['encrypt']) 与 $rs['password'] 比较、双写 selselectect 绕过、UNION 同时控制 password/encrypt（c6c6e122d028f5e37f845c8660374b78 / '1'）、图06 登录成功且 UPDATE c_admin 报错回显整条 payload，均与原文一致。与既有 web-generic-sqli-login-union-forge-admin-known-md5 的边界差异成立：该卡变体要求固定盐已知，本卡盐来自被 UNION 伪造的同一行、无需知晓真实盐，非同一条链。severity=critical、confidence=high 恰当（有成功截图）。未验证点：password() 函数源码未给全，哈希未本地复算（以图06 成功后行为证）；siteurl/phtml/栏目 getshell 已 merge 到 web-php-rce-zhicms-manage-set-siteconfig-write 等既有卡；XDcms 3.0.1 为测试版本非受影响区间，未设 affected_versions；frontmatter 无 sources/source_url。
url: /docs/web/generic/sqli/web-generic-sqli-union-salted-hash-universal-password/
draft: false
kb_aliases:
- 加盐万能密码
- union 控制 encrypt 字段
- 登录注入绕过加盐哈希
- password encrypt 联合查询
---

## 一句话结论

登录逻辑用「按用户名查出整行 -> 取该行 encrypt 盐 -> 用 password(输入, 盐) 重新计算并和该行 password 字段比较」时，若用户名存在 UNION 注入，攻击者可以伪造一行同时控制 password 与 encrypt 两个字段：把 password 填成本地预先算好的 `password('123456','1')`、encrypt 填 `'1'`，再以 123456 登录，即可不知道真实口令而通过校验。

## 原理

- 登录代码：`select * from admin where username='$username'`，取 `$rs['encrypt']` 作为盐，计算 `$password = password($_POST['password'], $rs['encrypt'])`，再与 `$rs['password']` 比较。
- 由于 `$username` 直接拼接且过滤函数可绕过，UNION SELECT 可以返回攻击者构造的“管理员行”，同时决定 `password` 列（期望的最终哈希）与 `encrypt` 列（参与计算的盐）。
- 攻击者本地调用同一 `password` 函数计算 `password('123456','1')`，把结果放进 UNION 的 password 列，encrypt 列填 `'1'`；服务端用该盐对提交的 123456 重新计算，结果与伪造的 password 列一致，判定登录成功。
- 关键点：盐和哈希都来自同一行且均可被注入控制，比较在应用层完成；这不是撞库或破解真实口令，而是把“数据行”本身伪造出来。
- 前置的 SQLi 还要绕过过滤：`preg_replace('/select/','',$str)` 只删一次，`seleselectect` 删除中间的 `select` 后恰好还原为 `select`，即双写绕过。

## 触发条件

- 登录查询存在可 UNION 的 SQL 注入（列数已知、回显行进入认证逻辑）。
- 认证逻辑从查出的行读取盐与哈希，并用可预测/可复现的函数重新计算比较。
- 过滤只做单次字符串替换（可双写/大小写/注释绕过），未使用参数化查询。
- 攻击者可获得或复刻应用的 `password` 函数（源码审计/逆向/同版本开源代码）。

## 利用步骤

1. 确认登录参数注入与列数（ORDER BY/UNION 试探），确认过滤规则（如 select 单次删除 -> 双写 `seleselectect`）。
2. 从源码取出 `password($plain, $salt)` 实现，本地计算 `password('123456','1')`，得到目标哈希（原文得到 `c6c6e122d028f5e37f845c8660374b78`）。
3. 构造 UNION SELECT：把哈希放到 password 列、`'1'` 放到 encrypt 列，其余列用数字占位，`#` 注释原语句。
4. 提交 `username=<payload>&password=123456`，观察是否跳转后台。
5. 登录后按后台功能继续 getshell（配置写入、上传扩展、模板编辑等）。

## PoC

```http
POST /index.php?m=xdcms&c=login&f=check HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

username=q'union selselectect 1,2,'c6c6e122d028f5e37f845c8660374b78' password,'1' encrypt,5,6,7,8,9,10#&password=123456&verifycode=&button=
```

```text
# 使过滤后还原为：
username=q'union select 1,2,'c6c6e122d028f5e37f845c8660374b78' password,'1' encrypt,5,6,7,8,9,10#
# 服务端 password('123456','1') == c6c6e122d028f5e37f845c8660374b78 -> 登录成功
```

## 变体与关联

- 变体：盐字段名可能是 `salt`、`encrypt`、`token`，哈希字段可能是 `password`、`pwd`；按实际列顺序映射即可。
- 变体：若 UNION 被过滤，可尝试报错注入+`updatexml` 改行、堆叠 UPDATE 直接改管理员 password/encrypt、或二阶注入。
- 关联：[[web-generic-sqli-php-md5-raw-true-binary-ffifdyop]]（利用 md5 原始二进制特性绕过）、[[web-generic-sqli-mysql-false-injection-implicit-cast-constant-true]]（隐式类型转换恒真绕过）、[[web-generic-auth-admin-backdoor-password-skip]]（认证逻辑缺陷）。
- 边界：使用参数化查询、过滤严格或盐/哈希来自不同表不可联合控制时失效；password 函数若含随机数或不可复现逻辑也无法预计算。

## 检测与防御

- 检测：登录请求 username 中出现 `union`、双写关键字、`#`/注释；登录成功后紧跟 `update ... set last_ip` 等异常语句报错；同一账号短时间异常登录。
- 防御：登录查询使用参数化/预编译；过滤无法作为安全边界，不能依赖 `preg_replace` 黑名单；认证比较使用 `password_verify`/`hash_equals`，盐与哈希从数据库真实行读取且不接受注入行；对登录失败统一响应并限制频率。
