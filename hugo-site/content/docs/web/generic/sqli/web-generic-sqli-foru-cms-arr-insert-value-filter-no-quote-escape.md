---
id: web-generic-sqli-foru-cms-arr-insert-value-filter-no-quote-escape
title: ForU CMS arr_insert/arr_update 参数值仅做关键字替换不转义引号：INSERT/UPDATE 值拼接闭合堆叠注入
type: scenario
domain: web
path: web/generic/sqli
technique: sqli-insert-update-value-broken-filter-no-quote-escape
tags:
- php
- sql-injection
- cms
- code-audit
- insert
- update
- stacked-query
- blacklist-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V992
  verified_at: '2026-11-21T18:02:35+08:00'
  notes: 已对照原文核对：str_safe/str_isafe 两个过滤函数强度差异（值侧仅关键字 str_replace、大小写敏感、不转义引号）、arr_insert/arr_update 拼接方式、admin/cms_chip.php act=add 入口与 PDO query 执行、PoC c_name=kkk...);select user()# 及两张截图（200 操作成功、phpMyAdmin 写入行）均一致；dedup 仅命中自身及近邻非同链；原文未写受影响版本。
url: /docs/web/generic/sqli/web-generic-sqli-foru-cms-arr-insert-value-filter-no-quote-escape/
draft: false
kb_aliases:
- arr_insert SQL注入
- str_isafe 注入
- ForU-CMS 注入
- 过滤函数只替换关键字不转义引号
- INSERT 值拼接堆叠注入
---

## 一句话结论

ForU CMS 的 `arr_insert()`/`arr_update()` 在为 INSERT/UPDATE 拼值列表时，参数名走 `str_safe()`（`htmlspecialchars` + 关键字替换，单引号被实体化），参数值却只走 `str_isafe()`——它仅把少数 SQL 关键字替换成 HTML 实体，**完全不处理单引号、注释符且区分大小写**；因此任意进入这两个函数的可控参数值都可用 `','1'...);select ...#` 闭合值列表并堆叠第二条语句，造成 SQL 注入。

## 原理

- **两个「安全函数」强度不同**：`str_safe($str)` = `str_isafe(htmlspecialchars($str))`，`htmlspecialchars` 把 `'` 转成 `&#039;`，拼接时无法闭合字符串；而 `str_isafe($str)` 只做 `str_replace`，黑名单为 `'SELECT '`、`'insert '`、`'update '`、`'delete '`、`' and'`、`'drop table'`、`'script'`、`'*'`、`'%'`、`'eval'`，把命中项替换成对应 HTML 实体串。
- **值拼接只用了弱的那个**：`arr_insert()` 中 `$tmp_key[] = "`" . str_safe($k) . "`"`（键安全），`$tmp_value[] = "'" . str_isafe($v) . "'"`（值不安全）；`arr_update()` 同理 `"... `str_safe($k)` = '" . str_isafe($v) . "'"`。开发者以为用同名「safe」函数过滤过就算安全，实际值侧引号原样进入 SQL。
- **黑名单本身形同虚设**：`str_replace` 区分大小写，`'SELECT '` 只匹配全大写带尾空格，小写 `select` 不在黑名单（`insert `/`update `/`delete ` 匹配的是小写带空格形式，大写又绕过）；`or`、`||`、`&&`、注释符 `#`/`-- ` 均未过滤；`'eval'` 的替换目标还是拼错的 `$#101;val`。即便命中，替换结果是 HTML 实体串（如 `sel&#101;ct`），并不阻止其它注入构造。
- **PDO::query 多语句**：执行处 `$this->_db->query($sql)` 直接把整串交给 MySQL，PDO MySQL（mysqlnd）用 `query()` 执行时支持多语句，故闭合后可堆叠 `select`/任意语句。
- **注入结果**：以 `c_name=kkk','1','1','1');select user()#` 为例，拼接后的 INSERT 变成先插入一行 `(kkk,1,1,1)`，再执行 `select user()`，其余原参数与右括号被 `#` 注释。原文实测返回「操作成功」，phpMyAdmin 中看到被插入的数据行。

## 触发条件

- 目标为 ForU CMS，且能访问 `admin/cms_chip.php` 的 `act=add`（或其他调用 `arr_insert()`/`arr_update()` 的入口；后台功能需相应权限，或配合未授权/CSRF）；
- 参数值原样取自 `$_POST`/`$_GET` 并传入 `arr_insert()`/`arr_update()`；
- 数据库连接为 PDO MySQL 且 `query()` 允许多语句（原文环境即如此），或利用单语句注入（如报错/布尔）也成立；
- 黑名单未覆盖目标关键字（小写 `select`、`or`、注释符天然可过）。

## 利用步骤

1. 定位入口：`admin/cms_chip.php` 的 `act=add` 分支把 `c_name/c_code/c_content/c_safe` 直接交给 `arr_insert($data)`，结果为 `INSERT INTO chip (列...) VALUES (...)`。
2. 在值参数中闭合字符串与值列表：`c_name=kkk','1','1','1');` 使 VALUES 列表提前闭合。
3. 追加任意语句并以 `#` 注释剩余拼接：`select user()#`（小写 select 不被大小写敏感的黑名单命中）。
4. 发包后确认执行：响应返回成功提示、表中出现注入时写入的行或时间/报错布尔差异。

## PoC

```http
POST /ForU-CMS/admin/cms_chip.php HTTP/1.1
Host: 10.11.25.84
Content-Type: application/x-www-form-urlencoded
Cookie: token_user=...; cmsurl_back=...

c_name=kkk','1','1','1');select user()#&c_code=11111&c_content=111111&c_safe=0&submit=&act=add
```

```sql
-- arr_insert 拼接结果（示意）
INSERT INTO chip (`c_name`,`c_code`,`c_content`,`c_safe`)
VALUES ('kkk','1','1','1');select user()#','11111','111111','0')
```

原文截图：Burp 发包返回 200「操作成功」；phpMyAdmin 中 `cms_1chip` 表可见 id=7、`c_name=kkk`、`c_code=1`、`c_content=1`、`c_safe=1` 的注入写入行。

## 变体与关联

- 同类调用点：原文指出全局所有调用 `arr_insert()`/`arr_update()` 且值可控的地方都存在同原理注入（碎片、频道、模型等模块），换入口即可复用同一 payload 形态。
- 黑名单绕过变体：大小写混写（`SeLeCt`）、`or`/`||`、注释符、函数替代（`user()`/`database()`/`extractvalue()` 等报错注入）、无空格写法；`' and` 只匹配小写带前导空格形式。
- 检测思路：审计中看到「成对的 safe 函数对 key 用强函数、对 value 用弱函数」以及「黑名单式关键字替换被当作 SQL 过滤」即应优先怀疑；`arr_insert`/`arr_update` 这类按数组拼 SQL 的 helper 是常见写入点。
- 关联：[[web-generic-sqli-php-arr2sql-array-key-update-injection]]（同类按数组拼 SQL helper，但问题在「只转义值不转义键」的 UPDATE 列名注入，与本卡「值侧过滤函数不转义引号」正好互补）；[[web-generic-sqli-jizhicms-comment-add-id-field-insert]]（同为 INSERT 值拼接注入，但入口是用字段白名单漏掉 `id`，本卡是过滤函数本身可绕过）；[[web-generic-sqli-stacked-query-statement-chaining]]（本卡闭合后堆叠第二条语句的通用前提）。

## 检测与防御

- 检测：请求体在参数值中出现 `'`, `)`, `#`、堆叠 `;select`、`extractvalue`/`updatexml` 等注入特征；后台日志中 `arr_insert` 相关操作携带异常引号；数据库审计看到同一请求内多条语句。
- 防御：放弃字符串拼接，全部改用预处理语句（PDO `prepare/execute` 绑定参数）；必须拼接时值侧使用 `PDO::quote`/`mysqli_real_escape_string` 并强制类型；不要用关键字黑名单冒充 SQL 过滤（黑名单可绕且不处理引号）；限制数据库账户权限、关闭多语句（如使用 prepare 或 mysqli 单语句 API）；后台接口加权限校验与 CSRF 防护。
