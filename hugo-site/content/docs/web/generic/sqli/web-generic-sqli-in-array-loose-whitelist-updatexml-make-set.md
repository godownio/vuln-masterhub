---
id: web-generic-sqli-in-array-loose-whitelist-updatexml-make-set
title: PHP 非严格 in_array 白名单（range(1,COUNT(*))）+ 数值位 SQL 注入：or/concat/sub/hex 被黑名单过滤时用 updatexml(1,make_set(3,'~',(select flag from flag)),1) 报错读出
type: scenario
domain: web
path: web/generic/sqli
technique: php-in-array-loose-whitelist-updatexml-make-set-sqli
tags:
- php
- sqli
- error-based
- in-array
- loose-comparison
- updatexml
- make-set
- blacklist-bypass
- source-audit
- web
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1448
  verified_at: '2026-12-21T01:41:09+08:00'
  notes: 已对照原文全文与关键图（02 config.php stop_hack 正则、05 报错回显图）核对：in_array 未开 strict + range(1,COUNT(*)) 白名单、数值位 SELECT ... WHERE id=$id、stop_hack 黑名单内容、updatexml+make_set(3,'~',...) 拼串与 ~ 前缀截断原理、PoC 均与原文一致；flag 值以 <flag> 占位，未含比赛/团队/作者/项目名。示例字符串改为中性占位。dedup 候选均非同链。未在本地复跑。
url: /docs/web/generic/sqli/web-generic-sqli-in-array-loose-whitelist-updatexml-make-set/
draft: false
kb_aliases:
- in_array 非严格 白名单 绕过
- range(1, COUNT(*)) in_array
- updatexml make_set 代替 concat
- 数值位 SQL 注入 updatexml
- id=4 and updatexml 绕过
- updatexml 报错截断 ~ 前缀
---

## 一句话结论

入口先用 `in_array($id, range(1, COUNT(*)))` 做白名单（未开 strict），再把 `$id` 原样拼进 `SELECT * FROM user WHERE id=$id`，中间只过一个 `stop_hack()` 正则黑名单。因为 in_array 是松散比较，`id=4 and (select updatexml(1,make_set(3,'~',(select flag from flag)),1))` 以「前导数字 4」骗过白名单（PHP 5/7），整串又落进数值位 SQL 注入；黑名单禁用了 `or`/`concat`/`sub`/`hex`/`union` 等，但没禁 `and` 与 `make_set`——用 `make_set(3,'~',子查询)` 充当 concat 并加 `~` 前缀，绕过 updatexml 报错「从第一个特殊字符起才回显」的截断，报错里直接带出 flag。

## 原理

- **in_array 未开 strict**：`$whitelist = range(1, $row['COUNT(*)'])` 是整数数组；`in_array($id, $whitelist)` 默认松散比较。PHP 5/7 中 int 与「前导数字」字符串比较时字符串取前导数值：`"4 and (select ...)"` 数值化为 4，命中白名单（原文亦以 `id=1'` 演示绕过）。PHP 8 起数字与含尾随字符的字符串比较改为按字符串处理，此绕过失效。
- **数值位注入**：`$sql = "SELECT * FROM user WHERE id=$id"`，`$id` 不以引号包裹，不用闭合引号即可追加 `and (子查询)`。
- **stop_hack 黑名单**：正则 `insert|delete|or|concat|concat_ws|group_concat|join|floor|/\*|\*|\.\./|\./|union|into|load_file|outfile|dumpfile|sub|hex|file_put_contents|fwrite|curl|system|eval`，逐个 `preg_match("/$hack/i", $value)`，命中即 `die`。注意：`and`、`select`、`from`、`make_set`、空格、逗号、括号都不在名单里；`or` 在名单里（会误伤含 or 的单词）。
- **为何用 make_set 代替 concat**：`concat`/`concat_ws` 被禁，MySQL 的 `make_set(3,'~',x)` 返回 `'~,x'`（make_set(bits, str1, str2…) 按 bits 选串并以逗号连接），既拼上了 `~` 又能包住子查询结果，不在黑名单内。
- **为何要加 `~` 前缀**：updatexml 的报错形如 `XPATH syntax error: '<内容>'`，只回显从第一个特殊字符/字母开始的内容——当查询结果以数字开头（如 `7701abcd`）时，数字开头部分被截掉只剩 `abcd`。在前面拼一个 `~`（0x7e，比如常见的 `concat(0x7e,(...),0x7e)`），报错就从 `~` 开始完整显示。
- 最终回显：`XPATH syntax error: '~,<flag>'`（`make_set` 的逗号分隔符也一并显示）。

## 触发条件

- 入口白名单用 `in_array`/`==` 等非严格比较，且白名单是数字型数组（`range`、`rate_items` 等）；
- 用户输入随后拼进 SQL，且可放在数值上下文（`WHERE id=$id`）或能用前导数字构造合法值；
- 过滤是关键字黑名单而非参数化，且遗漏 `and`/`make_set` 等可替代语法；
- 数据库为 MySQL，错误信息回显到页面（updatexml 报错注入前提）。

## 利用步骤

1. 审计源码：找到 `$whitelist = range(1, COUNT(*))` 与 `in_array($id, $whitelist)`（无 strict）、`$sql = "SELECT * FROM user WHERE id=$id"`，以及 `stop_hack()` 黑名单。
2. 确认黑名单未覆盖 `and`、`make_set`、空格；`or`、`concat`、`sub`、`hex`、`union`、`*`、`/*` 等被禁。
3. 构造 `id=4 and (select updatexml(1,make_set(3,'~',(select flag from flag)),1))`：`4 ...` 先骗过 in_array，再作为子查询进入 updatexml。
4. 读报错：`XPATH syntax error: '~,<flag>'`。
5. 若数据以数字开头被截断，`~` 前缀保证从符号开始显示；需要分片时把 `sub`/`hex` 换成 `mid`/`ascii` 等未禁函数。
6. 若页面不回显报错，可换布尔/时间盲注（如 `and if(...,sleep(2),0)`，`and` 未被禁）。

## PoC

```text
GET /index.php?id=4 and (select updatexml(1,make_set(3,'~',(select flag from flag)),1)) HTTP/1.1
Host: localhost

响应：XPATH syntax error: '~,<flag>'
（URL 编码后为 id=4%20and%20(select%20updatexml(1,make_set(3,%27~%27,(select%20flag%20from%20flag)),1))）
```

## 变体与关联

- 关联：[[web-generic-sqli-piwigo-rate-in-array-loose-rating-injection]]（同族：in_array 非严格白名单 + 数字前缀 payload 同时过校验并注入，那条链是 INSERT 位时间盲注）。
- 关联：[[web-generic-sqli-mysql-error-payload-syntax-mutation]]（updatexml 报错被过滤时的语法变形：make_set/export_set 代 concat、`~` 前缀、`!!!` 代空格等）。
- 关联：[[web-generic-file-upload-in-array-loose-upload-whitelist-bypass]]（in_array 未开 strict 的数字前缀绕过）、[[web-php-in-array-loose-compare-zero-string-gate-bypass]]（数组含 0 时的 in_array 松散绕过）。
- 变体：黑名单若禁 `and`，可试 `&&`/`xor`/`or`；禁 `make_set` 可用 `export_set`、`concat_ws`（未被禁时）、`insert()` 等拼串函数；需要引号时用 `char()`。
- 边界：`in_array(..., true)` / `intval()` / 正则数字校验、参数化查询、PHP 8 环境、报错被屏蔽时该链不成立。

## 检测与防御

- 修复：`in_array($id, $whitelist, true)` 或 `intval`/类型校验后使用；SQL 全部参数化（预处理+绑定），不拼字符串。
- 过滤：黑名单只能当辅助，漏一个关键字（如本文的 `and`/`make_set`）即被绕过；关闭页面 SQL 报错回显（`display_errors`、`mysqli_report`）。
- 检测：参数值以数字开头后跟 `and`/`or`/括号/`select` 等；请求中出现 `updatexml`、`extractvalue`、`make_set`、`export_set`、`0x7e` 等特征。
