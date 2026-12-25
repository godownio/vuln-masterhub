---
id: web-generic-sqli-unicode-casefold-after-filter-touppercase
title: 关键字正则过滤后 toUpperCase 拼进 SQL：用 ı/ſ 等 Unicode 字符折叠成 UNION SELECT 绕过关键字黑名单
type: scenario
domain: web
path: web/generic/sqli
technique: unicode-casefold-after-filter-touppercase-sqli-bypass
tags:
- web
- sqli
- blacklist-bypass
- unicode
- case-folding
- nodejs
- mysql
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1268
  verified_at: '2026-12-14T19:50:31+08:00'
  notes: 已对照原文核对：safeKeyword 以 /(union|select|;|--)/is 过滤后仍用 toUpperCase 拼进 SQLite 查询；ı(U+0131)/ſ(U+017F) 大写折叠为 I/S，payload 与原文一致（unıon ſelect 1,(ſelect flag from flags),3）。已在本地 SQLite 验证该 UNION 语句可解析并带出 flags 列。原文未标注组件版本，affected_versions 省略正确。
url: /docs/web/generic/sqli/web-generic-sqli-unicode-casefold-after-filter-touppercase/
draft: false
kb_aliases:
- Unicode 大小写折叠注入
- ı ſ 绕过 union select
- toUpperCase 后注入
- 关键字过滤后大写
- dotless i long s SQLi
---

## 一句话结论

应用先用大小写不敏感的正则（如 `/(union|select|;|--)/is`）过滤输入，再把输入 `.toUpperCase()` 拼进 SQL 时，可用 Unicode 小写字符 `ı`（U+0131，无点 i）与 `ſ`（U+017F，长 s）构造 `unıon ſelect`：过滤阶段它们不是 `union`/`select`，随后 `toUpperCase()` 按 Unicode 折叠成 `UNION SELECT`，注入语句在数据库中生效。

## 原理

- **过滤与使用之间存在变换**：`safeKeyword()` 用正则检查原始字符串，SQL 拼接却使用 `keyword.toUpperCase()` 的结果。校验看到的是「原样字符串」，数据库执行的是「大写后的字符串」，两层表示不一致。
- **Unicode 大小写映射不是一一对应**：JavaScript（以及 Java/Python 等）的 `toUpperCase()` 按 Unicode 规则折叠，`'ı'.toUpperCase() === 'I'`、`'ſ'.toUpperCase() === 'S'`；反向还有 `'K'.toLowerCase() === 'k'`。因此 `unıon` 不含子串 `union`，正则 `/union/i` 不命中，但大写后正好是 `UNION`。
- **注入成立**：示例查询把 `username.toUpperCase()`、`password.toUpperCase()` 直接插进 `SELECT * FROM users WHERE username = '...' AND password = '...'`；在 password 中闭合引号后写 `unıon ſelect 1,(ſelect flag from flags),3`，大写折叠后成为 `UNION SELECT`，列数与 `users` 表一致（id/username/password）即可取出 flags 表内容。
- **为什么 `/i` 救不了**：正则的 `i` 只做常规大小写等价，不会把 `ı` 视为 `i`、`ſ` 视为 `s`；这是 Unicode 折叠与 ASCII 大小写比较的差异。
- **同类变形**：希腊/西里尔字母、全角字符、Kelvin 符号等在不同语言的大小写映射中也存在一对多/多对一关系，凡是「先过滤后归一化/大写/小写」的链路都可能被折叠差异穿透。

## 触发条件

- 输入先经过基于关键字（union/select/注释符等）的过滤，之后又做 `toUpperCase()`/`toLowerCase()`/Unicode 归一化再拼进 SQL。
- 过滤使用 ASCII 大小写不敏感匹配，未对 Unicode 做 NFKC 归一化或字符集白名单。
- 数据库/驱动接受折叠后的关键字（MySQL 等常规环境满足）。
- 注入点位于可闭合的字符串上下文，且结果可回显或可布尔/时间判定。

## 利用步骤

1. 审计代码：确认过滤函数与 SQL 拼接之间对同一变量做了大小写/编码变换（本例 `safeKeyword()` 后 `toUpperCase()`）。
2. 确认数据库与列数：原查询 `SELECT * FROM users` 为 3 列，UNION 需要 3 列。
3. 构造 payload：`' unıon ſelect 1,(ſelect flag from flags),3`（`ı`=U+0131、`ſ`=U+017F，按目标编码做 URL 编码）。
4. 发送登录请求，密码字段填入上述 payload；大写折叠后执行 `UNION SELECT`，登录响应/回显带出 flags 内容。
5. 若结果不回显，改用布尔或时间盲注：`' AND (ſelect ... )` 等同样可用折叠字符绕过关键字过滤。

## PoC

```http
POST /login/ HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

username=peri0d&password=' un%C4%B1on %C5%BFelect 1,(%C5%BFelect flag from flags),3'
```

```text
# 过滤看到的字符串：' unıon ſelect ...   （不含 union/select）
# toUpperCase 后：   ' UNION SELECT 1,(SELECT FLAG FROM FLAGS),3
# 拼接后的 SQL：SELECT * FROM users WHERE username = 'PERI0D' AND password = '' UNION SELECT 1,(SELECT FLAG FROM FLAGS),3'
```

## 变体与关联

- **同机制非 SQL 场景**：[[web-generic-auth-uppercase-after-filter-dotless-i-admin-bypass]]（注册用户名过滤后大写，ı 变 I 得到 ADMIN）、[[web-generic-auth-unicode-casefold-login-upper-lower-conflict]]（ſ 同时满足大写与小写条件）。
- **JS 关键字构造**：[[web-nodejs-js-keyword-regex-string-construction-bypass]]（运行时拼接/编码构造被禁字符串，与本卡的 Unicode 折叠互补）。
- **其它 SQL 关键字绕过**：[[web-generic-sqli-sqlite-union-values-select-filter-bypass]]（VALUES 替代 SELECT）、[[web-generic-sqli-postgres-waf-comment-quote-bypass]]（注释拆关键字）。
- **边界**：过滤在大小写变换之后、或使用 Unicode 感知的归一化（NFKC + casefold）时本链不成立；数据库对标识符/关键字的大小写处理不同也会影响结果。

## 检测与防御

- **修复**：参数化查询/预编译，禁止拼接；过滤与使用之间不要做会改变语义的编码/大小写变换；必须校验时先做 Unicode NFKC 归一化，再用白名单比对。
- **检测**：请求参数中出现 `ı`（U+0131）、`ſ`（U+017F）、`K`（U+212A）等非常用字符且伴随 SQL 关键字片段；同一参数在日志中折叠后出现 union/select；登录接口异常请求量。
- **测试侧提醒**：本卡为授权测试环境的注入方法，字符编码与数据库类型需按目标确认。
