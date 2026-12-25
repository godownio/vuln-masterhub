---
id: web-generic-sqli-hql-nhibernate-antlr-error-mssql-cast-extraction
title: NHibernate HQL 注入黑盒识别与 MSSQL 报错取数：Antlr 解析异常/查询泄漏定位 ORM，user→dbo 确认库型
type: scenario
domain: web
path: web/generic/sqli
technique: nhibernate-hql-blackbox-identification-mssql-cast-extraction
tags:
- sqli
- hql
- nhibernate
- dotnet
- mssql
- error-based
- fingerprint
- api
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V987
  verified_at: '2026-11-21T02:02:30+08:00'
  notes: 已对照原文与截图核对：Antlr.Runtime.NoViableAltException、Hibernate operation 生成 SQL 泄漏、user 到 dbo 的 nvarchar 转 int 报错均与原文一致；waitfor 触发 Antlr 报错为推断（原文未明示），未复现
url: /docs/web/generic/sqli/web-generic-sqli-hql-nhibernate-antlr-error-mssql-cast-extraction/
draft: false
kb_aliases:
- HQL 注入识别
- Antlr.Runtime.NoViableAltException
- ApiController 中 Service 函数出错
- user 函数判断 dbo
- HQL 报错注入
- NHibernate 注入
- 用户名查重接口注入
---

## 一句话结论

黑盒接口的 JSON 报错里出现 `Antlr.Runtime.NoViableAltException` 和 `Hibernate operation: could not execute query] select user0_.USERCODE as USERCODE13_ …` 时，可以判定输入进入的是 HQL/NHibernate（原文环境为 .NET `ApiController`）而不是原生 SQL；此时 T-SQL 专属语法（`waitfor delay` 等）会在 HQL 解析层就报错，应改用 HQL 能接受的函数（如 `user`、`substring`），并借 MSSQL 隐式转换错误（`and 1=user` → “在将 nvarchar 值 'dbo' 转换成数据类型 int 时失败”）确认库型、再逐位取数。

## 原理

- **HQL 由 ANTLR 语法解析**：HQL 不是 SQL 方言，而是 ORM 的查询语言，语法由 ANTLR 生成；用户输入被拼进 HQL 文本后，出现 `waitfor`、`@@version` 等 T-SQL/非 HQL 记号时，解析器先抛 `Antlr.Runtime.NoViableAltException`，根本到不了数据库。原文报错中的类型前缀 `Antlr.Runtime`（.NET 命名空间）与 `ApiController 中 Service 函数出错` 共同指向 NHibernate。
- **ORM 异常泄漏生成语句**：NHibernate 执行失败时会把生成 SQL 拼进异常消息，形如 `could not execute query] select user0_.USERCODE as USERCODE13_, user0_.AREACODE as AREACODE13_, … from … user0_ … ErrorCode [245]`。这暴露了实体别名、字段映射与数据库错误码，既能确认 ORM/HQL，也能帮助理解注入点上下文的拼接结构。
- **HQL 合法函数仍会落到 SQL**：`user`、`substring` 等名字可以被 HQL 解析器接受并进入生成的 SQL；在原查询的 WHERE 表达式位置追加 `and 1=user`，SQL Server 实际计算 `USER` 函数得到 `dbo`。
- **MSSQL 隐式转换报错**：条件是 `1=user`，左边是 int、右边是 nvarchar `'dbo'`，SQL Server 把 nvarchar 转 int 失败并回显原值——“在将 nvarchar 值 'dbo' 转换成数据类型 int 时失败”。这一条错误同时证明：表达式确实被执行（不是 HQL 解析报错）、后端是 SQL Server、`user` 函数可用且返回 dbo。后续用 `substring(...)` 等 HQL 合法表达式配合类型转换/布尔差分即可逐位提取数据。
- 文章早期误判：`waitfor delay` 报错、`and user='1` 不返回差异数据，是因为 `'1'` 也是字符串比较，而 `1=user` 才触发 int/varchar 转换；在 HQL 注入里必须同时满足“HQL 语法合法”与“数据库层错误可见”两个条件。

## 触发条件

- 用户输入被字符串拼接进 NHibernate/Hibernate 的 HQL（如 `createQuery("… where username='" + name + "'")`），未用参数绑定。
- 接口回显异常详情（原文 JSON：`{"success":false,"code":"","msg":"ApiController中Service函数出错。原因：…"}`），包含异常类名或 ORM 消息。
- 后端数据库为 MSSQL（用于类型转换报错通道）；若是其他数据库，这个具体错误不出现，需要换成对应的报错/布尔通道。
- 注入值处于 WHERE 表达式位置，能追加 `and <表达式>`。
- 可绕过前置 WAF（原文用跨参数注释包裹，见关联卡）以投递关键字。

## 利用步骤

1. **定位隐藏接口**：目录扫描时全站 302，仅一个目录（`/tz`）响应长度不同；观察 URL 结构为“模块/方法名”，于是不扫文件而按方法名字典 fuzz（`/tz/add` 200）。
2. **以必填校验补齐参数**：先返回“用户名不能为空”，加 `username=1` 后返回“真实姓名不能为空”，再按提示加 `realname`；身份证字段用英文 `identity/idcard` 均不对，最终用拼音缩写 `sfzh`（身份证号）才通过。错误只给中文字段标签时，按中文含义猜英文名/拼音缩写。
3. **确认注入**：`username=1'` 触发后端报错/异常；`username=1' and 1='1` 返回“此用户名【1' and 1='1】已存在!”，改为 `1' and 1='2` 返回不存在 → 布尔注入成立（这是用户名查重/注册接口，重复性判断直接反馈数据库交互结果）。
4. **绕 WAF**：直接 `union select` 等被流量型 WAF 拦截；用 `a=/*&username=<payload>&b=*/` 跨参数注释包裹后放行（见关联卡）。
5. **识别 HQL/NHibernate**：尝试 HQL 非法的 T-SQL 语法（如 `waitfor delay`）获得 `Antlr.Runtime.NoViableAltException`；构造报错时拿到 `Hibernate operation: could not execute query] select user0_….` 的生成 SQL 泄漏。
6. **确认库型**：`and 1=user and 1='1` → 报错回显 `dbo`，确认 SQL Server；此前对 HQL 的猜测由此落地。
7. **报错取数**：用 HQL 合法函数 + MSSQL 类型转换报错（如 `substring`、字符比较配合转换失败）逐位提取库名/表名/账号密码；原文据此定位到账号密码。
8. **横向复用**：拿到账号密码后到其他平台撞库并进入后台（原文后续链），说明该注入的实际影响不止单站。

## PoC

原文给出的关键请求片段（未在本机执行；`realname`/`sfzh` 为原文猜出的参数名）：

```http
GET /tz/add?username=1' and 1='1&realname=1&sfzh=111' HTTP/1.1
Host: www.A.com

-> {"success":false,"code":"","msg":"此用户名【1' and 1='1】已存在!"}
```

```http
GET /tz/add?username=1' and 1=user and 1='1&realname=1&sfzh=111' HTTP/1.1
Host: www.A.com

-> {"success":false,"code":"","msg":"ApiController中Service函数出错。原因：…在将 nvarchar 值 'dbo' 转换成数据类型 int 时失败。"}
```

HQL 解析异常（示意，原文称尝试 `waitfor delay` 时出现该异常）：

```text
{"success":false,"code":"","msg":"ApiController中Service函数出错。原因：引发类型为"Antlr.Runtime.NoViableAltException"的异常。"}
```

ORM 查询泄漏（截图可见实体字段别名，节选）：

```text
Hibernate operation: could not execute query] select user0_.USERCODE as USERCODE13_,
user0_.AREACODE as AREACODE13_, …, user0_.SFZH as …, … from … user0_ …
ErrorCode [245]; 在将 varchar 值 'd' 转换成数据类型 int 时失败。
```

原文未给出最终取数的完整报错 payload，仅展示了 `user`/`substring` 思路与 Burp Intruder 单字符差异（`d` 与其余字符响应长度不同），复现时需按目标 HQL 拼接上下文调整。

## 变体与关联

- **WAF 投递**：[[web-generic-sqli-waf-comment-cross-parameter-wrap-bypass]]（原文绕 WAF 的跨参数注释包裹）。
- **HQL 逃逸到原生 SQL**（Java Hibernate）：[[web-generic-sqli-hibernate-hql-function-keyword-escape]]、[[web-generic-sqli-hibernate-hql-sql-function-escape]]、[[web-generic-sqli-hibernate-hql-backslash-escape-union]]。这些卡利用 HQL 函数把片段还原成原生 SQL；本条是基础拼接注入 + 黑盒识别 + MSSQL 报错，不依赖 HQL 逃逸函数。
- **同 ORM 基础注入**：[[cookieshop-custorder-search-jpql-concat-injection]]（Java JPA/JPQL 拼接，后台已知源码）；本条为 .NET/NHibernate 黑盒。
- **MSSQL 类型转换报错**：[[web-generic-sqli-mssql-function-arg-cast-error-waf-vector]]（函数参数/返回值包装）、[[web-generic-sqli-mssql-bitnot-negation-type-error-safedog]]（比较运算与操作数交换）；本条的特殊点是先用 `1=user` 同时完成“库型识别 + dbo 回显”。
- 边界：详细错误关闭、统一异常页、WAF 对 ORM 异常关键字做拦截时，识别与报错通道同时失效，只剩布尔盲注；`Antlr` 报错也可能来自其他 ANTLR 语法解析器，需结合 `Hibernate operation`/实体别名一起判断。

## 检测与防御

- 根因：HQL 全部使用命名参数/位置参数绑定（`:name`、`?` + `setParameter`），禁止字符串拼接，尤其是“查重/注册/搜索”这类直接拼接用户名的接口。
- 不向客户端回显异常类型、ORM 生成 SQL、数据库错误原文；统一 `invalid request` 类错误页，避免攻击者借报错完成 ORM/库型识别。
- 审计：搜索 `createQuery(`/`createSQLQuery(` 的字符串拼接点；对 NHibernate/Hibernate 项目重点检查“存在性检查”与动态排序/条件拼接。
- 检测：请求参数出现 `and 1=user`、`substring(`、`waitfor`、`union select` 等组合；响应体出现 `Antlr.Runtime`、`Hibernate operation`、`ErrorCode [245]`、`nvarchar` 转换失败等错误特征；WAF 对跨参数注释包裹（见关联卡）告警。
- 数据库最小权限；应用账号不应具备读取任意表/系统视图的能力。
