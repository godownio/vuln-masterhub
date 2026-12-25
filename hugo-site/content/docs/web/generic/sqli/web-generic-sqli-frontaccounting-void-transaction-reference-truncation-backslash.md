---
id: web-generic-sqli-frontaccounting-void-transaction-reference-truncation-backslash
title: FrontAccounting 作废交易二次 SQL 注入：grn_batch.reference 列截断留下悬空反斜杠逃逸 find_refline_id 的引号，filterType 以数字前缀同时绕过 PHP switch 与 MySQL 隐式转整型
type: scenario
domain: web
path: web/generic/sqli
technique: frontaccounting-void-transaction-reference-truncation-backslash-sqli
tags:
- sqli
- php
- mysql
- second-order
- backslash
- truncation
- type-juggling
- code-audit
- erp
- frontaccounting
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1374
  verified_at: '2026-12-18T19:08:43+08:00'
  notes: 已对照原文与全部 22 张图核对：html_cleanup/html_specialchars(ENT_QUOTES)、find_refline_id 的 LEFT('$reference',...) 原样拼接（//sqli 注释）、handle_void_transaction→void_transaction→restore_last→get_reference→_get 调用链、get_systype_db_info 的 switch 与 case ST_SUPPRECEIVE→grn_batch/id/reference、add_grn_batch 用 db_escape 拼接与 reference 列 60 字节截断（61 字节末尾双反斜杠落库为以单反斜杠结尾）、PHP switch 与 MySQL 隐式转整型实测、select('3123131232aaaa'+23)=3123131255、filterType 响应 22506 ms 均与原文/截图一致；与原文一致地未设 cve（原文未给编号）与 affected_versions（界面 2.4.6 为测试环境，原文未声明受影响区间）。dedup 复查仅命中本卡自身，4 条 related 为不同链/层次场景。
url: /docs/web/generic/sqli/web-generic-sqli-frontaccounting-void-transaction-reference-truncation-backslash/
draft: false
kb_aliases:
- FrontAccounting SQL 注入
- FrontAccounting void_transaction 注入
- 作废交易 二次注入
- reference 列截断 反斜杠
- 悬空反斜杠 二次注入
- find_refline_id 注入
- grn_batch reference 注入
---

## 一句话结论

FrontAccounting 的 `includes/db/class.reflines_db.inc` 里 `find_refline_id($reference, $type)` 把从数据库读出的 `$reference` 原样拼进 `LEFT('$reference', CHAR_LENGTH(prefix))` 的字符串字面量（不经过 `db_escape()`）；攻击者在采购收货单 `grn_batch.reference`（VARCHAR(60)）写入 61 字节、以 `\\` 结尾的引用号，利用 MySQL 非严格模式把合法转义对 `\\` 截断成单个悬空 `\`，再经 `admin/void_transaction.php` → `void_transaction()` → `$Refs->restore_last()` → `get_reference()` → `find_refline_id()` 回读进该 SQL，末尾 `\` 转义掉闭合引号完成注入；`$type`（POST `filterType`）用 `+25,25) or sleep(1)#` 这种「数字前缀 + SQL 尾巴」同时通过 PHP `switch` 的松散比较与 MySQL 的字符串转整型，`sleep(1)` 在 WHERE 中按行求值造成延时（原文响应 22506 ms）。

## 原理

**1）输入过滤与哪些字符可用。** `includes/session.inc` 对 `$_GET`/`$_POST`/`$_REQUEST`/`$_SERVER` 先做 `html_cleanup()`，其内部 `html_specialchars()` 用 `htmlspecialchars($str, ENT_QUOTES, ...)` 把单双引号实体化——请求里放不进原始引号，但反斜杠 `\` 原样保留。应用大部分 SQL 参数用 `db_escape()`（加引号 + 转义）处理，但 `find_refline_id` 中的 `$reference` 没走 `db_escape()`。

**2）sink：`$reference` 原样拼接。** `includes/db/class.reflines_db.inc` 的 `find_refline_id()` 构造：

```php
$sql = "SELECT * FROM ".TB_PREF."reflines WHERE trans_type=".db_escape($type)
     . " AND CHAR_LENGTH(`prefix`) AND LEFT('$reference', CHAR_LENGTH(`prefix`)) = `prefix`"; // sqli
if ($fallback)
    $sql .= " UNION SELECT * FROM ".TB_PREF."reflines WHERE trans_type=".db_escape($type)." AND `prefix`=''";
```

`$reference` 来自 `get_reference($type, $trans_no)`（`includes/references.inc` → `$Refs->_get()`），即从交易表读回的单据引用号，不是请求参数——这是一个二次注入点。

**3）source：可控 `reference` 与 60 字节截断制造悬空反斜杠。** 采购收货录入（`purchasing/po_entry_items.php` 的 insert 流程，或 `po_receive_items.php` 的 `process_receive_po()`）把 `$_POST['ref']` 赋给 `$grn->reference`，经 `add_grn()` → `add_grn_batch()` 执行 `INSERT INTO grn_batch (..., reference, ...)`，这一处用了 `db_escape()`。但 `reference` 列宽 60 字节：
- 提交 61 字节且以 `\\`（两个反斜杠）结尾的引用号时，`db_escape` 把 `\\` 转义成 `\\\\`，本次 INSERT 的字面量完全合法（MySQL 解转义还原为两个反斜杠，不存在引号逃逸）；
- MySQL（非严格 `sql_mode`）把 61 字节逻辑值静默截断到 60 字节：最后一个字节被砍掉，两个反斜杠只剩一个，落库值以单个 `\` 结尾（转义对的奇偶性被截断翻转）；
- 若直接提交较短的单反斜杠（如 `001/2018\`），写入阶段同样引用 `$reference` 的查询会因 `\'` 转义掉引号而报错；超长 1 字节的 `\\` 才能让「写入」合法、而「回读复用」时才炸。

**4）触发链。** `admin/void_transaction.php` 在 `$_POST['ConfirmVoiding']` 存在时调用 `handle_void_transaction()`，把 `$_POST['filterType']` 当 `$type` 传入 `void_transaction($type, $_POST['trans_no'], ...)`；后者调用 `$Refs->restore_last($type, $type_no)` → `get_reference($type, $id)` → `$Refs->_get()`，其中 `get_systype_db_info($type)` 把 `$type` 映射到表与字段（`case 25`（ST_SUPPRECEIVE）→ `grn_batch` / `id` / `reference`）→ 读回 reference → `find_refline_id($reference, $type)`。

**5）`$type` 双语境类型混淆绕过。** `filterType=+25,25) or sleep(1)#`：
- PHP `get_systype_db_info($type)` 的 `switch ($type)` 在 PHP 7 是松散比较（`==`），以数字前缀开头的字符串 `+25,...` 被判为 25 → 命中 `case 25`；不命中会走到 `display_db_error(..., exit: true)`；
- MySQL 侧 `_get()` 里 `v.type=$type`（`db_escape` 带引号）与整型列比较：MySQL 把字符串按前导数字转成 DOUBLE，`'+25,25) or sleep(1)#'` → 25，同样命中；
- 引号已被 ENT_QUOTES 实体化，注入尾巴就挂在数字后面。

**6）突破后的 SQL 形态。** `$reference` 结尾的单 `\` 转义掉 `LEFT('` 的闭合引号，字符串字面量继续吞掉 `', CHAR_LENGTH(prefix)) = prefix UNION SELECT * FROM <TB_PREF>reflines WHERE trans_type=`，直到 `db_escape($type)` 的开引号才闭合；于是 `<TYPE>` 的尾巴 `+25,25) or sleep(1)#` 落到可执行位置：`+25` 与 `,25)` 把 `LEFT(` 补成 `LEFT('<被吞字面量>' + 25, 25)`（字符串 + 整型隐式转数，原文演示 `select ('3123131232aaaa'+23)` → 3123131255），随后 `or sleep(1)` 生效、`#` 注释掉行尾残余。原文给出的最终 SQL 形如：

```sql
SELECT * FROM 0_reflines WHERE trans_type='+25,25) or sleep(1)#' AND CHAR_LENGTH(`prefix`)
  AND LEFT('20170042222222222222222222220170042222222222222221222222221\', CHAR_LENGTH(`prefix`)) = `prefix`
UNION SELECT * FROM 0_reflines WHERE trans_type='+25,25) or sleep(1)#' AND `prefix`=''
```

（原文字面展示的第二处 filterType 写作 `and sleep(1)`，两处理应为同一 `$type`；真正生效的是突破引号后落在裸 SQL 位置的那一处。）`WHERE ... OR sleep(1)` 对每行求值，原文一次响应耗时 22506 ms。

## 触发条件

- FrontAccounting（原文界面显示测试版本 2.4.6；原文未声明受影响版本区间），后端 MySQL 处于非严格 `sql_mode`（超长截断只产生 warning 不报错）。
- 攻击者能以采购/库存角色录入收货单（`po_entry_items.php` / `po_receive_items.php`）并控制 `ref`，并能访问 `admin/void_transaction.php` 作废该交易（需管理员权限，原文界面为 Administrator）。
- `find_refline_id` 中 `$reference` 未转义、按 `LEFT('$reference', ...)` 拼接。
- `filterType` 能同时满足 PHP switch 的松散比较与 MySQL 的隐式转整型（PHP 7 语义；PHP 8 对非 numeric string 与数字的比较已收紧）。

## 利用步骤

1. 登录 FrontAccounting，进入采购收货录入（`purchasing/po_entry_items.php?NewGRN=Yes`），`ref` 填 61 字节且以 `\\` 结尾的串（其余字段按正常收货单填），提交后确认 `0_grn_batch.reference` 落库为 60 字节且以单个 `\` 结尾（原文 `select * from 0_grn_batch` 第 3 行）。
2. 打开作废交易页（`admin/void_transaction.php`），选中该记录，抓包把 `filterType` 改为 `+25,25) or sleep(1)#`（URL 编码 `%2b25%2c25)%20or%20sleep(1)%23`），`trans_no`/`selected_id` 填该交易号，带页面会话当时的 `_token`/`_random` 提交。
3. 观察响应耗时：`sleep(1)` 在 WHERE 中按行求值，响应显著延迟（原文 22506 ms）；据此可换布尔/报错/时间盲注手法读数据。

## PoC

```http
POST /FA1/purchasing/po_entry_items.php?JsHttpRequest=0-xml HTTP/1.1
Content-Type: application/octet-stream

supplier_id=1&OrderDate=12/31/2018&ref=001100422222222222222222222201700422222222222222212222/2018\\&supp_ref=&dimension=0&StkLocation=DEF&delivery_address=N/A&_stock_id_edit=102&stock_id=101&qty=1&price=200.00&Comments=&Commit=Process%20GRN&_token=<会话令牌>&_random=<随机数>
```

```http
POST /FA1/admin/void_transaction.php?JsHttpRequest=0-xml HTTP/1.1
Content-Type: application/octet-stream

filterType=%2b25%2c25)%20or%20sleep(1)%23&FromTransNo=1&ToTransNo=999999&date_=12/31/2018&memo_=&trans_no=3&selected_id=3&ConfirmVoiding=%u7EE7%u7EED%u8FDB%u884C&_token=<会话令牌>&_random=<随机数>
```

`filterType` 解码为 `+25,25) or sleep(1)#`；`ConfirmVoiding` 只需存在（原文为浏览器提交的「继续进行」编码）。原文响应耗时 22506 ms。

## 变体与关联

- 同类「截断制造悬空反斜杠」：[[web-generic-sqli-addslashes-then-substr-truncation-quote-breakout]]（PHP 层 substr 截断）；[[web-generic-sqli-mysql-column-truncation-backslash-pair-dangling]]（通用版：MySQL 列宽截断吃掉转义对的一半）。
- 类型混淆绕过：[[web-generic-sqli-php-switch-mysql-numeric-prefix-type-bypass]]；`switch` 弱比较另见 [[ctf-web-php-switch-loose-compare-numeric-prefix-require-traversal]]。
- 存库后回读再拼接的二次注入家族：[[web-generic-sqli-session-username-db-value-second-order-or-one]]。
- 变体：列宽 N 则用 N+1 字节且末尾 `\\` 的输入；`po_receive_items.php` 路径（`$_POST['ref']` → `process_receive_po` → `add_grn`）同样可达；注入表现可换成 `or sleep(n)`、布尔或报错表达式。
- 修复：原文指出官方已通过 commit 修复；防御上应对 `$reference` 同样 `db_escape`/参数化，不要把库内值原样拼进 SQL，并开启严格 SQL 模式。

## 检测与防御

- 检测：`grn_batch.reference` 等字段出现以 `\` 结尾或长度恰为列宽的记录；`filterType`/交易类型参数出现数字前缀 + 非数字尾巴（`,25)`、` or `、`#`）；SQL 日志出现 `LEFT('...\'` 字面量不闭合；作废交易接口出现异常耗时。
- 防御：所有 SQL 参数化（含回读值）；`filterType` 先用白名单映射成整数再使用；对 `reference` 做长度上限校验（不允许超过列宽）；MySQL 设 `STRICT_ALL_TABLES` 让截断直接报错；对 `find_refline_id` 的 `$reference` 也走 `db_escape`。
