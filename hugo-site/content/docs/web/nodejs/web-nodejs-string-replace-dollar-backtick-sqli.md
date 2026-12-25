---
id: web-nodejs-string-replace-dollar-backtick-sqli
title: Express 拼接 SQL 时 String.replace 的替换值注入：用 $` 触发特殊替换模式引入模板前缀，免引号完成 SQLi
type: scenario
domain: web
path: web/nodejs
technique: nodejs-string-replace-dollar-backtick-sqli
tags:
- nodejs
- express
- sqli
- javascript
- string-replace
- parser-differential
- waf-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1092
  verified_at: '2026-12-12T22:04:08+08:00'
  notes: 已对照原文源码与截图08-14核对：req.url原始串逗号检查用%2C绕过、$`特殊替换模式展开模板前缀闭合单引号形成or 1=1#、res.sendFile(/flag)下载成功；替换后SQL形态按ECMAScript语义推导与截图12文档一致；与16603文章同题卡web-nodejs-replace-replacement-pattern-dollar-prefix-sqli技术同链但投递绕过不同（%2C对比重复参数），并列保留待批次合并评审；未复跑PoC
  additional_notes: 2026-12-12 批次合并：文章 16603 的同链卡 web-nodejs-replace-replacement-pattern-dollar-prefix-sqli 已并入本卡（投递侧重复参数 JSON 分段绕过作为变体），同链卡删除，避免双卡并列。
url: /docs/web/nodejs/web-nodejs-string-replace-dollar-backtick-sqli/
draft: false
kb_aliases:
- String.replace 注入
- $` 替换模式 SQL 注入
- 免引号 SQL 注入
- req.url 逗号过滤绕过
- 模板前缀注入
- JSON 参数拼接 SQL
---

## 一句话结论

Node.js/Express 代码把 SQL 模板中的 `{username}` 占位符用 `sql.replace("{username}", username)` 替换、且 username 来自 `JSON.parse(req.query.info)` 时，即使单引号/双引号/反斜杠被过滤，只要替换值里放入 `$`` 就能触发 ECMAScript 的特殊替换模式——`$`` 会展开为「匹配位置之前的整段模板」，从而把模板前缀（含一个未闭合单引号）注入进 SQL，形成 `'...' or 1=1 #` 的免引号注入；同时 `req.url.match(/\,/)` 只检查未解码的原始 URL，把 JSON 里的逗号写成 `%2C` 即可让检查失效。

## 原理

- **String.replace 的特殊替换模式**：ECMAScript 规定当 replace 的第二个参数是字符串时，替换串中的 `$$`、`$&`、`` $` ``、`$'`、`$n` 等序列有特殊含义。其中 `` $` ``（美元符+反引号）会展开为「当前匹配子串之前的原始字符串部分」。很多开发者只把它当普通文本拼接，未意识到用户可控的替换值会被当作模式串解析。
- **模板前缀注入**：模板 `select * from userinfo where username = '{username}' and password = '{password}'` 中 `{username}` 之前的文本是 `select * from userinfo where username = '`（恰好以一个单引号结尾）。攻击者把 username 设为 `` $`or 1=1# ``（不含任何引号），替换后该值变成「模板前缀 + or 1=1#」，最终 SQL 为 `... where username = 'select * from userinfo where username = 'or 1=1#' and password = '...'`：前缀里的单引号把前一个字符串字面量闭合，`or 1=1` 成为布尔条件，`#` 注释掉后续（MySQL）。攻击者自身的输入完全不含引号，因此绕过 `/\'|\"|\\/` 过滤。
- **为什么能通过 JSON 与逗号检查**：`req.url` 是原始请求行（百分号编码未解码），`/\,/ig` 看不到 `%2C`；而 Express 的 query 解析器会先解码再赋给 `req.query.info`，`JSON.parse` 拿到的是含真实逗号的合法 JSON。这是「过滤检查解析前字符串、业务使用解析后值」的解析器差分。
- **成立前提**：查询走字符串拼接（`connection.query(sql)` 直接执行），且数据库是 MySQL（`#` 注释）或可用 `-- ` 等价注释；JSON 中必须出现逗号分隔字段，才需要 `%2C` 绕过。

## 触发条件

- 路由把 JSON 串从 query 参数取出并 `JSON.parse`，再取字段拼进 SQL 模板，用 `String.replace` 逐个替换占位符。
- 防护是对 `req.url` 的原始串做字符检查（如逗号）与对字段值做引号/反斜杠黑名单，未在 SQL 层使用参数化查询。
- 数据库支持 `#` 或 `-- ` 注释，且 `or 1=1` 之类永真条件可让查询返回行。
- 占位符在模板中的位置前面存在可被 `$`` 引入的「未配对引号」等结构（本例模板前缀以单引号结尾）。

## 利用步骤

1. 观察请求：确认参数是 `?info=<JSON>` 形式，服务端 `JSON.parse` 后把字段拼进 SQL。
2. 先用合法 JSON 测试逗号检查：把 `,` 写成 `%2C`，确认 `req.url.match(/\,/)` 不再命中且业务仍能解析（`{"username":"111"%2C"password":"123"}` 返回正常业务错误）。
3. 构造替换注入：username 设为 `` $`or 1=1# ``，password 任意；URL 编码后提交：
   `?info={"username":"$`or+1=1%23"%2C"password":"1111"}`
4. 服务端执行 `replace` 后 SQL 变为 `... username = 'select ... username = 'or 1=1#' and password = '1111'`，返回全部用户记录，命中 `rs.length>0` 分支（如 `res.sendFile('/flag')`）拿到结果。

## PoC

```http
GET /?info={"username":"$`or+1=1%23"%2C"password":"1111"} HTTP/1.1
Host: target
```

对应的服务端关键代码：

```js
if (req.url.match(/\,/ig)) { res.end('hacker1!'); }
var info = JSON.parse(req.query.info);
if (info.username.match(/\'|\"|\\/)) { res.end('hacker2!'); }
var sql = "select * from userinfo where username = '{username}' and password = '{password}'";
sql = sql.replace("{username}", info.username);
sql = sql.replace("{password}", info.password);
connection.query(sql, ...);
```

替换后实际执行的 SQL：

```sql
select * from userinfo where username = 'select * from userinfo where username = 'or 1=1#' and password = '1111'
```

## 变体与关联

- 同属 ECMAScript 替换模式：`$&`（匹配子串本身）、`$'`（匹配之后的文本）、`$$`（字面 `$`）也可用于构造；若 `$`` 被过滤可尝试用 `$'` 引入模板后缀或 `$&` 重复占位符。
- 同类解析器差分：原始 URL 与解码后参数不一致造成的过滤绕过，见 [[web-nodejs-express-duplicate-query-array-json-parse-bypass]]、[[web-nodejs-express-array-concat-hash-login-bypass]]。
- 投递变体（并入自同链卡）：若逗号过滤同时检查解码后内容，可改用重复同名 query 参数把 JSON 分段，`JSON.parse([段1,段2])` 的数组 ToString 以逗号 join 还原完整 JSON，使请求原文不含逗号。
- 通用 SQL 注入手法与注释符替代见 [[web-generic-sqli-login-username-comment-universal-password]]。
- 边界：使用参数化查询/预编译、或对替换值做 `String.prototype.replace` 的回调形式（`replace(pat, () => value)`）时不成立；模板前缀不含可闭合引号时，需要换用其它注入结构。

## 检测与防御

- 防御：SQL 一律参数化（`connection.query('... where username = ?', [username])`），不要把用户值当 replace 的替换串；必须拼接时用回调形式 `sql.replace(pat, () => userValue)`，让替换值按字面量处理。
- 防御：不要用 `String.replace` 拼 SQL 模板；查询串过滤应对解码后的值做，且不能在应用层做 SQL 关键字黑名单。
- 检测：请求参数中出现 `` $` ``、`$'`、`$&`、`%2C` 等特征；SQL 日志中出现模板自身文本被重复拼接（如 `username = 'select * from`）或 `or 1=1#` 永真结构。
