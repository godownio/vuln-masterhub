---
id: web-generic-sqli-cms-docompare-eid-array-order-slice-implode-in-injection
title: 某文档/Wiki CMS docompare 的 eid 数组顺序绕过：is_numeric 只校验 eid[0]/eid[1]，array_slice 按 POST 提交顺序取前两元素，可控元素经 implode 拼入 WHERE eid IN (...) 注入
type: scenario
domain: web
path: web/generic/sqli
technique: cms-docompare-eid-array-order-slice-implode-in-injection
tags:
- php
- cms
- sql-injection
- array-parameter
- array-slice
- post-order
- implode
- in-clause
- input-validation-bypass
- code-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1474
  verified_at: '2026-12-21T14:37:20+08:00'
  notes: 已对照原文与截图核对：docompare 用 is_numeric 校验 eid[0]/eid[1]、array_slice 按 POST 提交顺序取前两元素、get_edition 数组分支 implode 直拼 WHERE eid IN() 注入均与原文代码一致；截图回显 root@localhost/库名/5.5.53 与 admin MD5 一致；原文未贴完整 payload，卡内 PoC 已注明为按代码重构；dedup 仅自匹配，相关候选非同链；原文只称某 CMS，未设 affected_versions。未验证点：PoC 未执行。
url: /docs/web/generic/sqli/web-generic-sqli-cms-docompare-eid-array-order-slice-implode-in-injection/
draft: false
kb_aliases:
- eid 数组顺序绕过
- array_slice 键顺序注入
- is_numeric 只校验 eid[0] eid[1]
- POST 数组顺序 eid 注入
- implode IN 注入
- docompare 注入
- get_edition IN 注入
- 某 CMS 无限制注入
---

## 一句话结论

某文档/Wiki CMS 的 `docompare()` 用 `is_numeric($this->post['eid'][0])` / `is_numeric($this->post['eid'][1])` 检查 POST 数组的两个固定键，后面却用 `array_slice($this->post['eid'], 0, 2)` 按数组**位置**取前两个元素传给 `get_edition()`。PHP 数组保持 POST 提交时的键顺序，攻击者在请求体里把带注入 payload 的元素放在 `eid[0]`/`eid[1]` 之前提交，`array_slice` 取到的就是 payload 元素；`get_edition()` 对它走 `is_numeric($eid)` 为假的数组分支，`implode(",", $eid)` 后原样拼进 `SELECT * FROM ...edition WHERE eid IN ($eid)`，造成无引号 SQL 注入（原文截图回显 user()=root@localhost、库名、version()=5.5.53 及管理员 MD5）。

## 原理

- **漏洞函数 `docompare()` 的校验与取值（原文片段）**：

  ```php
  if(@!is_numeric($this->post['eid'][0]) || @!is_numeric($this->post['eid'][1])){
      $this->message($this->view->lang['parameterError'],'index.php',0);
  }
  $edition = $_ENV['doc']->get_edition(array_slice($this->post['eid'], 0, 2));
  ```

- **检查按「键」、取值按「位置」**：
  - 检查只校验 `eid[0]`、`eid[1]` 两个键的值是不是数字；其它键的值完全不检查。
  - `array_slice($arr, 0, 2)` 的第二个参数是偏移量：从数组第 0 个**位置**起取 2 个元素（按数组内部顺序），不是取键名为 0、1 的两个元素。
  - PHP 数组不会按 key 自动排序，保持插入顺序；PHP 解析 POST 参数时也按请求体里的提交顺序插入键，因此 `eid[9]=...` 只要在 body 中先于 `eid[0]`/`eid[1]` 出现，就排在数组前面（原文：POST 传进去后键不会自动排序，传的时候是什么顺序，接收到的就是什么顺序）。
  - 于是提交 `eid[9]=<payload>&eid[0]=1&eid[1]=2` 时：`is_numeric(eid[0])`、`is_numeric(eid[1])` 为真（通过检查），但 `array_slice($this->post['eid'], 0, 2)` 按位置返回 `[payload, 1]`——攻击者控制的非数字值进入了 `$eid`。
- **sink：`get_edition($eid)` 的数组分支**：

  ```php
  function get_edition($eid){
      $editionlist = array();
      if(is_numeric($eid)){
          $edition = $this->db->fetch_first("SELECT * FROM ".DB_TABLEPRE."edition WHERE eid=$eid");
          ...
      } else {
          $eid = implode(",", $eid);                     // 无过滤、无引号
          $query = $this->db->query(" SELECT * FROM ".DB_TABLEPRE."edition WHERE eid IN ($eid)");
          while($edition = $this->db->fetch_array($query)){ ... }
      }
  }
  ```

  - `array_slice` 返回的是数组，`is_numeric($eid)` 为 false → 走 else 分支 → `implode(",", $eid)` 把两个元素用逗号连接后直接插入 `IN (...)`。
  - 攻击者元素排在第一个位置，于是 SQL 成为 `... WHERE eid IN (<payload>,1)`；用 `0) UNION SELECT ... -- -` 之类的 payload 闭合括号并注释掉尾部的 `,1)`，即可注入任意 SQL（原文截图比较页回显 `root@localhost`、`wiki`、`5.5.53` 及 `admin::0192023a7bbd73250516f069df18b500`）。
  - 注入发生在 `get_edition()` 内部，早于后续 `$edition[0]['did'] != $edition[1]['did']` 等业务判断，后续检查不阻挡注入查询本身执行。

## 触发条件

- 目标为某文档/Wiki CMS（原文只称「某 CMS」，未给产品名/版本区间），存在可访问的 `docompare` 动作（版本比较，POST `eid` 数组）。
- PHP 按提交顺序保留 POST 数组键顺序（默认行为），服务端没有对 `eid` 重新排序/白名单化。
- 请求同时带 `eid[0]`、`eid[1]`（数字，过 is_numeric 检查）和至少一个排在它们之前提交的任意键名元素（payload）；整组参数作为 POST 数组交给 `array_slice`。
- 数据库为 MySQL（可用 `)` 闭合 `IN (`、`-- -` 注释尾部）；回显、报错或时间可观测（原文用 union 回显验证）。

## 利用步骤

1. 定位 `docompare` 接口（POST 提交 `eid[0]=<num>&eid[1]=<num>` 的版本比较功能）。
2. 对照代码确认校验只查键 `0`/`1`，取值用 `array_slice($this->post['eid'], 0, 2)` 按位置取前两个。
3. 构造 POST body：把 payload 放到先出现的键（如 `eid[9]=<payload>&eid[0]=1&eid[1]=2`），保证 `eid[0]`、`eid[1]` 存在且为数字。
4. payload 形如 `0) UNION SELECT ... -- -`，拼出 `WHERE eid IN (0) UNION SELECT ... -- -,1)`；UNION 列数对齐 `edition` 表（`SELECT *`），并把要读的数据放到页面会显示的字段（time/author/word/images 等）。
5. 原文截图影响：比较页「历史版本」行回显 `root@localhost`（user()）、库名（截图 `wiki`）、`5.5.53`（version()），「同义词」框回显 `admin::0192023a7bbd73250516f069df18b500`（管理员 id::MD5 哈希）。

## PoC

原文没有贴出完整 payload，只贴了影响截图；按漏洞代码可构造如下：

```http
POST /index.php?... HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

eid[9]=0) UNION SELECT ... -- -&eid[0]=1&eid[1]=2
```

要点：

- payload 那个键必须比 `eid[0]`/`eid[1]` 在请求体中**先出现**，才会落在 `array_slice($eid, 0, 2)` 的第一个位置；
- `eid[0]`、`eid[1]` 必须是纯数字，过 `is_numeric` 检查；
- 生成的 SQL 形如 `SELECT * FROM <prefix>edition WHERE eid IN (0) UNION SELECT ... -- -,1)`；
- UNION 列数须与 `edition` 表一致（`SELECT *`），按页面用到的字段放回显值（如 user()、database()、version()、管理员账号与 MD5）。

## 变体与关联

- 同模式（校验的键 ≠ 实际取值的位置）：`is_numeric($arr[0])` 之后用 `array_slice($arr, 0, 2)` 按位置取值；同类还有 `array_shift()`/`array_pop()`/`reset()`/`array_values($arr)[0]`/`foreach` 取首元素等「按位置取值」与「按键校验」不一致的写法，配合 PHP 数组键顺序（POST 参数顺序、`parse_str`、JSON 对象顺序）即可把未校验元素送过校验点。
- 关联卡：[[web-generic-sqli-php-arr2sql-array-key-update-injection]]（PHP 数组键名当 SQL 列名注入）、[[web-generic-sqli-in-array-loose-whitelist-updatexml-make-set]]（IN 数组相关校验缺陷）、[[web-generic-sqli-niushop-getgoodsbylistconditions-attr-array-where-string]]（数组参数拼 where 字符串）。
- 边界：必须同时带 `eid[0]`、`eid[1]`（缺任一直接报参数错误）；若应用先 `array_values`/`ksort` 重排或先 `intval` 遍历则失效；依赖 MySQL 注释语法与 UNION 列数对齐；若 `$eid` 为标量则走 `is_numeric($eid)` 分支（`eid=$eid`，数字强制），无注入。

## 检测与防御

- 检测：POST 中 `eid[...]` 数组出现大量非数字值、非 0/1 键且排在 `eid[0]`/`eid[1]` 之前，或值中出现 `)`、`union`、`--`、`/*` 等 SQL 关键字；SQL 日志里 `IN (` 后拼接非数字或出现 `UNION`；请求的 `eid` 数组带多余键。
- 防御：校验与取值保持一致——把 `array_slice` 结果逐项 `is_numeric`/`intval` 强校验（或只取 `$eid[0]`、`$eid[1]` 两个固定键并转 int）；`get_edition()` 的 `IN` 条件用 `array_map('intval', $eid)` 后再 `implode` 或参数绑定；对数组键做白名单、拒绝未预期键；关闭 debug 与 SQL 错误回显。
