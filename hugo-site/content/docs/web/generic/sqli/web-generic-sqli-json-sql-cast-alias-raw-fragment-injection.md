---
id: web-generic-sqli-json-sql-cast-alias-raw-fragment-injection
title: json-sql 查询构造器把条件对象的 cast/alias 当原始 SQL 片段拼接：对象条件注入改变 SQL 语句
type: scenario
domain: web
path: web/generic/sqli
technique: json-sql-cast-alias-object-condition-raw-fragment-sqli
tags:
- nodejs
- json-sql
- sqli
- query-builder
- object-injection
- cast
- alias
- prepared-statement-bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1217
  verified_at: '2026-12-14T05:30:07+08:00'
  notes: 已对照原文核对：cast/alias隐藏参数被原样拼接、生成语句与原文控制台输出逐字一致、values仅含p1；原文仅展示构造器输出未连接数据库执行，卡片已注明；未复现
url: /docs/web/generic/sqli/web-generic-sqli-json-sql-cast-alias-raw-fragment-injection/
draft: false
kb_aliases:
- json-sql SQL 注入
- cast 参数注入
- alias 参数注入
- Node 查询构造器注入
- 对象条件 SQL 注入
---

## 一句话结论

Node.js 的 json-sql 查询构造器正常会把条件值作为预编译参数（`$p1`）处理，但当条件值是对象且携带隐藏参数 `cast` 或 `alias` 时，这些值会被原样拼接进 SQL 片段（如 `cast("id" as aaa'"bbb)`、`"id" as "aaa'"bbb"`）；开发者若把用户输入的 JSON 对象直接当查询条件，攻击者即可注入引号与 SQL 语法，改变最终执行的语句。

## 原理

- **json-sql 的定位**：它把 JS 对象描述（type/table/fields/condition）构造成 SQL 字符串与参数对象，正常路径下 condition 中的值会变成 `$pN` 占位符并放入 `values`，交给数据库预编译执行，因此开发者容易认为“这个库天然防注入”。
- **隐藏参数走原始拼接**：审计源码发现，条件值若是对象，`cast`、`alias` 这类“隐藏参数”（hipar）不进入参数化路径，而是被直接格式化进 SQL 文本：`cast("id" as <cast 值>)`、`"id" as <alias 值>`，中间没有任何标识符/关键字转义。
- **注入形态**：把 `cast` 或 `alias` 设为包含引号的字符串（如 `aaa'"bbb`），即可闭合/打乱原始片段，在生成的 SQL 中引入任意语法——原文输出显示生成语句为 `... where "name" = $p1 and cast("id" as aaa'"bbb);` 与 `... and "id" as "aaa'"bbb";`，只有 `name` 走了参数化，`cast/alias` 部分是攻击者原文。
- **为什么危险**：调用方通常直接把请求体对象传给 `condition`，对象里的任意键都会被当作查询结构处理；一旦进入 cast/alias 分支，预编译保护被绕过，SQL 注入成立。
- **根因**：查询构造器把“值”和“结构/片段”混在同一个用户可控对象里，并对片段类参数不做白名单或转义；参数化只覆盖了标量值路径。

## 触发条件

- Node.js 应用使用 json-sql（或同类把对象描述转 SQL 的构造器），并把用户输入的对象直接作为 condition/values。
- 条件值允许为对象，且库版本未对 `cast`/`alias` 等隐藏参数做转义或白名单。
- 生成的 SQL 被实际执行，且数据库账号有相应权限。
- 用户输入未经严格 schema 校验（未拒绝对象类型、未限制键名）。

## 利用步骤

1. 确认目标使用 json-sql 构造查询，且接口把 JSON 请求体中的对象直接作为 condition 传入。
2. 在某个条件字段上传入对象，加入 `cast` 或 `alias` 隐藏参数，值里带引号和 SQL 片段。
3. 观察/推测生成的 SQL：标量条件仍是 `$p1` 占位符，cast/alias 片段被原样拼入。
4. 构造闭合语句注入任意 SQL（联合查询、子查询、时间盲注等），按数据库类型调整语法。

## PoC

```javascript
var jsonSql = require('json-sql')();

function testselect(query) {
    var sql = jsonSql.build({
        type: 'select',
        table: 'users',
        fields: ['name', 'age'],
        condition: query
    });
    console.log(sql);
}

// 正常：id 值本应作为 $p2 参数
// 注入：id 传对象并使用隐藏参数 cast
testselect({"name":"wupco","id":{"cast":"aaa'\"bbb"}});
// 生成：select "name", "age" from "users" where "name" = $p1 and cast("id" as aaa'"bbb);
// values 只有 { p1: 'wupco' }，cast 片段未经参数化

testselect({"name":"wupco","id":{"alias":"aaa'\"bbb"}});
// 生成：select "name", "age" from "users" where "name" = $p1 and "id" as "aaa'"bbb";
```

说明：原文展示了构造器输出，未连接数据库执行；实际利用需把生成语句送入数据库，按目标库语法补全注入载荷。

## 变体与关联

- 同类“对象值/隐藏参数绕过参数化”：[[web-nodejs-mongodb-json-operator-injection-prefix-oracle]]（对象操作符进入 NoSQL 查询）、[[web-nodejs-mongodb-bson-unknown-bsontype-empty-query-takeover]]（对象使 BSON 条件消失）。
- 关联注入族：[[web-generic-sqli-mongodb-expr-function-json-injection-blind]]（JSON 对象注入操作符）、其它 ORM/查询构造器的 raw/order/group 参数注入。
- 变体：其它隐藏参数（如 sort/group 片段、函数名、表名/列名）若同样拼接，也可作为注入点；把注入放进子查询/表达式可扩大回显或盲注带宽。
- 边界：应用对 condition 做严格 schema 校验（只允许标量与固定键）、库版本修复对 cast/alias 的转义、或只允许预定义查询模板时，本手法失效。

## 检测与防御

- 不要把用户 JSON 对象直接作为查询结构；对 condition 使用严格 schema（只允许字符串/数字等标量，键名白名单）。
- 对查询构造器的片段类参数（cast/alias/order/group 等）做白名单或转义，禁止用户控制标识符与关键字；优先使用参数化覆盖所有值路径。
- 数据库账号最小权限，禁用不必要的堆叠/文件/命令能力；对拼接后的 SQL 做审计与慢查询监控。
- 检测：请求体条件值出现对象且含 cast/alias 等键；SQL 日志中出现非常规 `as`/cast 片段或引号；同一来源构造性参数的高频尝试。
