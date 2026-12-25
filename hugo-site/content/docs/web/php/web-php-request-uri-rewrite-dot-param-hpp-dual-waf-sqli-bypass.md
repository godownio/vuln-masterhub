---
id: web-php-request-uri-rewrite-dot-param-hpp-dual-waf-sqli-bypass
title: 双 WAF 的 $_REQUEST 视图错位：WAF1 遍历 $_REQUEST 只看到参数名点号归一化后被 i.d=123 覆盖的末值，WAF2 再从 REQUEST_URI 原串把 i_d=payload 回写进 $_REQUEST → 绕过双 WAF SQL 注入
type: scenario
domain: web
path: web/php
technique: request-uri-rewrite-dot-param-normalization-hpp-dual-waf-sqli
tags:
- php
- waf-bypass
- sqli
- request-uri
- parameter-normalization
- hpp
- superglobal
- parser-differential
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1404
  verified_at: '2026-12-20T03:34:42+08:00'
  notes: 已对照原文及图片核对（两段 WAF 源码、i.d 归一化覆盖/回写 var_dump 对照、PoC）；未实测
url: /docs/web/php/web-php-request-uri-rewrite-dot-param-hpp-dual-waf-sqli-bypass/
draft: false
kb_aliases:
- REQUEST_URI 回写 $_REQUEST 绕过
- 参数名点号转下划线 同名覆盖
- i.d 覆盖 i_d WAF 绕过
- 双 WAF $_REQUEST 视图错位
- dowith_sql dhtmlspecialchars 绕过
- 归一化影子参数 HPP
---

## 一句话结论

一个 PHP 应用在业务执行前串了两道 WAF：WAF1 遍历 `$_REQUEST` 对每个值做关键字黑名单（`dowith_sql()`，命中即 `exit()`），WAF2 又用 `$_SERVER['REQUEST_URI']` 原串按 `&`/`=` 重新解析并把每个参数值 `dhtmlspecialchars(addslashes())` 后写回 `$_REQUEST[原始参数名]`；由于 PHP 解析 query 时把参数名里的 `.` 归一化成 `_` 且同名参数后者覆盖前者，请求 `?i_d=<payload>&i.d=123` 到达 WAF1 时 `$_REQUEST` 里只剩 `i_d=123`（无害、过检），而 WAF2 从原串看到的 `i_d=<payload>` 与 `i.d=123` 是两个不同名字，随后把 `$_REQUEST['i_d']` 覆盖回 payload —— 业务读到的 `$_REQUEST['i_d']` 就是没过关键字过滤的注入串。

## 原理

- **前提知识 1：PHP 参数名归一化**。传入 `$_GET` 中的非法参数名会被替换为下划线：空格（0x20）、`+`（0x2b，URL 解码为空格）、`.`（0x2e）、`[`（0x5b）等经 fuzz 0–255 实测都会归一化成 `_`（fuzz 结果：32、43、46、91、95，其中 95 即 `_` 本身）。因此 `i.d` 在 PHP 解析后就是 `i_d`。
- **前提知识 2：HPP 同名后者覆盖**。同一 query 里重复出现的同名参数（含归一化后同名），PHP 只保留最后一个值：`?id=1&id=2` → `$_REQUEST` 为 `array(size=1) 'id' => '2'`。
- **前提知识 3：REQUEST_URI 保留原始形态**。`$_SERVER['REQUEST_URI']` 是原始请求行里的路径+query，不做参数名归一化：`explode("?", $_SERVER['REQUEST_URI'])` 得到的串里 `i.d` 仍是 `i.d`、`%20` 仍是 `%20`（实测 `?i%20d=1&i.d=2` → `i%20d=1&i.d=2`）。
- **两道 WAF 的代码**：
  ```php
  // WAF1（第 19-31 行）
  function dowith_sql($str) {
      $check = preg_match('/select|insert|update|delete|\'|\/\*|\*|\.\.\/|\.\/|union|into|load_file|outfile/is', $str);
      if ($check) { echo "非法字符!"; exit(); }
      return $str;
  }
  foreach ($_REQUEST as $key => $value) {
      $_REQUEST[$key] = dowith_sql($value);           // 遍历的是 PHP 归一化后的 $_REQUEST
  }
  // WAF2（第 32-42 行）
  $request_uri = explode("?", $_SERVER['REQUEST_URI']);
  if (isset($request_uri[1])) {
      $rewrite_url = explode("&", $request_uri[1]);
      foreach ($rewrite_url as $key => $value) {
          $_value = explode("=", $value);
          if (isset($_value[1])) {
              $_REQUEST[$_value[0]] = dhtmlspecialchars(addslashes($_value[1]));  // 用原串参数名回写
          }
      }
  }
  // 业务（第 43-47 行）
  if (isset($_REQUEST['submit'])) {
      $user_id = $_REQUEST['i_d'];
      $sql = "select * from users where id=$user_id";
      $result = mysql_query($sql);
      ...
  }
  ```
  `dhtmlspecialchars` 只把 `& " < > ( )` 替换成 `&amp; &quot; &lt; &gt; （ ）`（括号换全角），`addslashes` 只转义引号/反斜杠/NUL，都不做 SQL 关键字过滤——payload 不含这些字符即原样通过。
- **为什么能绕过（数据流）**：
  1. 请求 `?submit=&i_d=<payload>&i.d=123` → PHP 解析 query：`i.d` 归一化为 `i_d`，与前面的 `i_d` 同名，后者覆盖前者，`$_REQUEST = ['submit' => '', 'i_d' => '123']`（恶意 payload 在 WAF1 眼里根本不存在）。
  2. WAF1 遍历 `$_REQUEST`，`dowith_sql('123')` 通过 → 请求继续。
  3. WAF2 切 `REQUEST_URI` 原串：`i_d=<payload>` 与 `i.d=123` 是两个独立参数项（原串未归一化）→ 依次写 `$_REQUEST['i_d'] = dhtmlspecialchars(addslashes('<payload>'))`（把 `123` 覆盖回 payload）和业务不读的 `$_REQUEST['i.d'] = '123'`。
  4. 业务 `$user_id = $_REQUEST['i_d']` 即 payload → `select * from users where id=<payload>` 注入。
  - 对照实验（验证机制）：`?i_d=select&i.d=2` 在 PHP 侧首个 `var_dump($_REQUEST)` 为 `array(size=1) 'i_d' => '2'`；走完 REQUEST_URI 回写循环后变成 `array(size=2) 'i_d' => 'select', 'i.d' => '2'` —— 正是"原串中的恶意值经回写覆盖回 `i_d`"。
- **本质**：两道 WAF 对"参数名"的解析视图不一致（PHP 归一化+覆盖后的 `$_REQUEST` vs 原始 URI 串）：前一道校验的值与后一道写回的值不是同一个；攻击者用归一化出的"影子同名参数"让合法末值骗过第一道，再由第二道把恶意值亲自写回去。

## 触发条件

- PHP 应用（PHP 5 时代常见）；存在"先遍历 `$_REQUEST` 做关键字过滤，随后又基于 `$_SERVER['REQUEST_URI']` 原串重新解析并写回 `$_REQUEST`"的 WAF/过滤逻辑；业务从 `$_REQUEST` 取值拼 SQL。
- 目标 PHP 的参数名归一化行为（`.`/空格/`+` → `_`）与同名后者覆盖生效（PHP 5.x/7.x 主线一致；未闭合 `[` 等形态按版本验证）。
- 第二道 WAF 的清洗函数（`dhtmlspecialchars` + `addslashes`）不改变 payload 使用的字符：无引号、无括号、无 `& " < >`；关键字间用 `/**/` 代替空格。
- 能观察响应差异（报错/回显/延时）确认注入。

## 利用步骤

1. 读 WAF 源码确认两段逻辑：WAF1 过滤 `$_REQUEST` 值、WAF2 用 `REQUEST_URI` 原串按原始参数名回写 `$_REQUEST[...]`；确认业务读哪个键（本例 `$_REQUEST['i_d']`）。
2. 构造"影子同名参数"：在恶意参数之后追加一个归一化后同名的合法值 `i.d=123`（写法也可用 `i d=123`、`i+d=123`），使 PHP 侧归并后只剩 `i_d=123`，WAF1 只看到 `123`。
3. payload 避开 WAF2 的清洗字符且不含引号/括号：`-1/**/union/**/select/**/1,flag,3,4/**/from/**/users`。
4. 发送 `?submit=&i_d=<payload>&i.d=123`：WAF2 用原串把 `$_REQUEST['i_d']` 写成 payload，业务拼出注入 SQL。
5. 按回显调 union 列数/目标列取数据。

## PoC

```text
GET /index.php?submit=&i_d=-1/**/union/**/select/**/1,flag,3,4/**/from/**/users&i.d=123 HTTP/1.1
Host: <target>
```

说明：`i.d=123` 是归一化后与 `i_d` 同名的影子参数，PHP 侧末值覆盖使 WAF1 看到 `i_d=123`；WAF2 解析原串时 `i_d` 与 `i.d` 不同名，`$_REQUEST['i_d']` 被重新写成 payload，业务执行 union 查询并回显数据。

机制自测（等价最小复现）：

```php
// 请求 ?i_d=select&i.d=2 时
var_dump($_REQUEST);                        // 第 2 行：array(1) { ["i_d"]=> string(1) "2" }
// 走完 REQUEST_URI 回写循环后
var_dump($_REQUEST);                        // 第 13 行：["i_d"]=> "select", ["i.d"]=> "2"
```

## 变体与关联

- 关联：[[web-php-parse-str-param-name-normalization-ids-waf-bypass]]（参数名归一化绕过按原始串匹配的 IDS/WAF）、[[web-php-variable-name-normalization-waf-bypass]]（归一化字符表：空格/点/未闭合 `[`/`%00`）、[[web-php-request-order-post-shadow-request-filter-get-bypass]]（`$_REQUEST` 与 `$_GET` 取值错位）、[[web-php-request-uri-leading-slash-parse-url-false-waf-bypass]]（REQUEST_URI 解析失败 fail-open）。本卡的独特点：同一 `$_REQUEST` 被两道逻辑先后改写，归一化影子参数制造同名覆盖，让第一道校验的是"末值"而第二道写回的是"原值"。
- 变体：影子参数可写 `i d=123`（空格）、`i+d=123`（`+`）；WAF2 若只 `explode("=")` 一次，值里还可以带 `=`。
- 变体：若 WAF2 的清洗函数只做 `addslashes`，payload 只要避开引号；若 WAF2 先于 WAF1 执行，覆盖方向相反，需重新推导。
- 边界：若 WAF1 直接过滤 `$_GET`/`$_POST` 而不是 `$_REQUEST`，或 WAF2 回写前先做归一化/过滤，则此错位不存在；业务若读取 `$_GET`/`$_POST` 也需换相应来源分析。

## 检测与防御

- 检测：请求里出现"PHP 归一化前后同名"的重复参数（如 `i_d=...&i.d=...`、`x_y=...&x y=...`）；WAF 校验值与业务实际取值不一致；值中含 `/**/` 分隔的 SQL 关键字。
- 防御：统一参数解析——所有校验、过滤与业务都基于同一对象、同一归一化结果；WAF 不要用未归一化的原始参数名把值写回超全局（回写前先归一化并复用第一道过滤结果）；对同一参数名在归一化后重复出现直接拒绝；过滤后不得再从原始 URI 二次赋值；最终用参数化查询（预处理语句）兜底。
