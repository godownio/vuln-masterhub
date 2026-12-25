---
id: web-generic-sqli-escape-before-urldecode-second-order-encoding
title: PHP 转义后再 urldecode 的顺序错位注入：请求 %2527，mysql_real_escape_string/addslashes 不处理百分号，二次解码还原单引号
type: scenario
domain: web
path: web/generic/sqli
technique: php-escape-before-urldecode-second-order-encoding-sqli
tags:
- php
- sqli
- url-encoding
- urldecode
- mysql-real-escape-string
- addslashes
- filter-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V867
  verified_at: '2026-11-16T16:23:04+08:00'
  notes: 已对照原文与截图核对：user.php 示例为 mysql_real_escape_string($_GET['id']) 后 urldecode($id) 再拼 SELECT ... id='$id'（img/07），实验代码 addslashes 后 echo 再 urldecode（img/04），浏览器 ?a=1%27 回显 1\'（img/03）、?a=1%2527 回显 1%27（img/05），两次解码与转义先后顺序描述准确；%2527→%27→' 的推导成立。其余案例（Factory eval、yxcms 内核、pathinfo 上传、delfile）按半条链/失败案例跳过合理；dedup 最相近为 GBK 宽字节等不同手法，无 dup-scan pair。PoC 未实际执行
url: /docs/web/generic/sqli/web-generic-sqli-escape-before-urldecode-second-order-encoding/
draft: false
kb_aliases:
- 二次编码注入
- urldecode 二次解码注入
- mysql_real_escape_string 后 urldecode
- '%2527 注入'
- escape-then-decode SQLi
---

## 一句话结论

当 PHP 代码先用 `mysql_real_escape_string()`/`addslashes()` 转义、之后又对同一变量调用 `urldecode()` 再拼进 SQL 时，两者顺序颠倒可被二次编码绕过：请求传 `%2527`，PHP 接收时自动解码一次得到 `%27`，转义函数对 `%`、`2`、`7` 无动作，随后的 `urldecode()` 把 `%27` 还原为单引号 `'`，从而闭合 SQL 字符串实现注入。

## 原理

- **两次解码的来源**：PHP 对 `$_GET`/`$_POST` 的值会先做一次 URL 解码；应用又对其做一次 `urldecode()`，即总共两次解码。攻击者把单引号写成 `%2527`：第一次解码 → `%27`，第二次解码 → `'`。
- **转义与解码的顺序错位是关键**：`mysql_real_escape_string()`/`addslashes()` 只转义引号、反斜杠、NUL 等字符，对 `%25` 这样的百分号序列不敏感。如果转义发生在第二次解码之前，转义看到的是无害的 `%27`，等解码完成后单引号才出现，转义就完全失效。
- **为什么成立**：安全模型依赖“先把输入规范化（解码）再过滤/转义”。该写法是先过滤后规范化，等价于把过滤作用在错误的表示层上；任何“解码在过滤之后”的变换（`urldecode`、`html_entity_decode`、`base64_decode` 后拼 SQL 等）都会出现同类问题。
- **与双写/宽字节的区别**：不依赖数据库字符集（GBK 宽字节需要 `%df` 吞反斜杠），也不依赖过滤关键字被替换，只要目标拼接处是引号包裹的字符串上下文即可。

## 触发条件

- 目标为 PHP 应用，某参数存在“先 `mysql_real_escape_string`/`addslashes` 等转义，后 `urldecode`，再进入 SQL 拼接”的代码路径（常见于历史代码、二次封装的 `safe_url` 类函数）。
- 注入点位于 SQL 字符串上下文（单引号包裹），需要闭合引号。
- 两次解码后的内容未被后续白名单/类型转换覆盖。

## 利用步骤

1. 审计/黑盒定位同时出现 `mysql_real_escape_string`（或 addslashes）与 `urldecode` 的参数处理链，确认 SQL 拼接处引号包裹。
2. 先验证解码层行为：传 `?id=1%27`，若回显/报错中仍是 `\'`（被转义）说明单次编码被拦；传 `?id=1%2527`，若转义结果里出现 `%27` 且随后被再次解码，即可绕过。
3. 构造二次编码 payload：`?id=%2527 UNION SELECT ...-- -`，第一次解码为 `%27 UNION...`，第二次解码还原引号，闭合原查询进入联合/报错注入。
4. 按回显类型改用报错（extractvalue/updatexml）或布尔/时间盲注，逐步取库表字段。

## PoC

存在漏洞的参数处理（文章示例）：

```php
$id = mysql_real_escape_string($_GET['id']);
$id = urldecode($id);                 // 转义之后又解码，顺序错位
$sql = "SELECT * FROM users WHERE id='$id' LIMIT 0,1";
$result = mysql_query($sql);
```

解码层验证（文章实验):

```text
?a=1%27    -> 转义输出 1\'        （单次编码被转义，注入失败）
?a=1%2527  -> 转义输出 1%27，再 urldecode 得到 1'   （二次编码绕过）
```

注入请求：

```http
GET /user.php?id=%2527%20UNION%20SELECT%201,2,3--%20- HTTP/1.1
Host: target
```

## 变体与关联

- **同类顺序错位**：`urldecode` 换成 `html_entity_decode`、`base64_decode`、自定义替换函数同样适用；只要解码发生在转义之后即可复用。
- **与本卡相关的既有卡**：[[web-generic-sqli-tongda-oa-2013-ugo-oa-user-double-urlencode-error-injection]]（通达 OA 双重 URL 编码绕过过滤后拼 USER 查询）、[[web-generic-sqli-zhicms-cheaps-key-urldecode-stacked]]（双重 urldecode 绕过 ENT_QUOTES 转义）为具体产品实例，本卡是其通用原理形态。
- **组合绕过**：可叠加 GBK 宽字节（[[web-generic-sqli-gbk-wide-byte-escape-bypass]]）、数字型上下文（[[web-generic-sqli-mysql-escape-function-numeric-context-bypass]]）等手法；二次编码同时也可用于绕 WAF 的 `%27` 规则。

## 检测与防御

- **修复顺序**：先 `urldecode`/规范化，再校验/转义，最后拼接；更优做法是全面改用 PDO/预处理参数化查询，彻底消除拼接。
- **代码审计**：搜索 `urldecode`、`rawurldecode`、`html_entity_decode` 后接 SQL 拼接的路径；检查自定义 `safe_url`/过滤函数是否在解码前调用。
- **WAF/日志**：关注参数中出现 `%25`（尤其 `%2527`、`%2522`）的请求；对 SQL 关键字与二次编码同时出现的请求告警。
- **最小化影响**：数据库账户最小权限、关闭详细报错回显，避免报错注入直接取数。
