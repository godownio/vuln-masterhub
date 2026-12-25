---
id: web-generic-sqli-addslashes-then-substr-truncation-quote-breakout
title: addslashes 后 substr 截断到固定长度：末尾悬空反斜杠吃掉 SQL 包裹引号，配合另一参数 OR 1=1# 登录绕过
type: scenario
domain: web
path: web/generic/sqli
technique: addslashes-substr-truncation-dangling-backslash-sqli
tags:
- php
- sqli
- addslashes
- substr
- truncation
- login-bypass
- type-juggling
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1185
  verified_at: '2026-12-13T19:55:35+08:00'
  notes: 已对照原文与图片核对 addslashes 后 substr 截断留下悬空反斜杠；未实测登录绕过
url: /docs/web/generic/sqli/web-generic-sqli-addslashes-then-substr-truncation-quote-breakout/
draft: false
kb_aliases:
- addslashes 截断绕过
- substr 截断转义
- 悬空反斜杠注入
- 长度限制破坏转义
---

## 一句话结论

`sanitizeInput()` 先 `addslashes($input)` 再 `substr($input, 0, 20)` 截断：输入 19 位数字加一个单引号（共 20 字符）时，addslashes 变成 21 字符（数字 + `\` + `'`），substr 砍掉最后一位恰好丢掉引号、留下末尾的反斜杠。该反斜杠在 SQL 中把外层包裹的单引号转义掉，字符串不再闭合，后续 `AND password = '` 被吞进字符串；再用 password 参数提交 `or 1=1#` 完成条件并注释残余 SQL，登录绕过。

## 原理

- 转义与截断的顺序错误：`addslashes` 在长度限制之前执行，截断可能删掉被转义的字符本体（`'`）而留下转义符（`\`），使输入从「已转义」变成「以反斜杠结尾」。
- 拼接 SQL：`WHERE user = '$user' AND password = '$pass'`。user 值 `1234567890123456789\` 使 `...user = '1234567890123456789\'` 中的引号被转义，字符串字面量延续到 ` AND password = ` 之后，直到 password 前的 `'` 才闭合。
- password 提交 `or 1=1#` 后，WHERE 条件变为 `user = "1234567890123456789' AND password = " OR 1=1`，`#` 注释掉结尾引号，查询恒真。
- 关键点：addslashes 本身不等于安全，**任何对已转义字符串的截断/拼接/再次处理**都可能重新制造注入；长度恰好卡在转义字符与引号之间即可。
- 边界：先截断后转义、使用参数化查询、或 `substr` 长度不是「输入长度+1」这类临界值时失效（需按实际代码调长度）。

## 触发条件

- 输入先 addslashes 再按固定长度截断（或反之但截断逻辑可切掉转义对的一部分）。
- 截断后的值拼进 SQL 字符串字面量。
- 存在第二个可控字段（如 password）用于补全/注释 SQL。
- 数据库为 MySQL（`#` 注释、`\` 转义）。

## 利用步骤

1. 确认 `sanitizeInput` 的 addslashes 与 substr 顺序及长度（如 20）。
2. user 提交 `19位数字'`（总长等于长度限制），保存后进入 SQL 的值以 `\` 结尾。
3. password 提交 `or 1=1#`，补全字符串并让 WHERE 恒真。
4. 登录成功后可进一步用报错/时间盲注读取数据。

## PoC

```php
public function sanitizeInput($input, $length = 20) {
  $input = addslashes($input);
  if (strlen($input) > $length) { $input = substr($input, 0, $length); }
  return $input;
}
// SQL: "SELECT COUNT(p) FROM user WHERE user = '$user' AND password = '$pass'"
```

```http
POST /login HTTP/1.1
Content-Type: application/x-www-form-urlencoded

user=1234567890123456789'&passwd=or 1=1#
```

生成的 SQL：

```sql
SELECT COUNT(p) FROM user WHERE user = '1234567890123456789\' AND password = 'or 1=1#'
```

## 变体与关联

- 变体：截断长度调整时相应改变数字位数，使「数字 + \ + '」恰好被砍在引号处；多字节编码/GBK 下可配合宽字节。
- 关联：addslashes 后二次解码产生新反斜杠（苹果CMS 卡）、先转义后截断的通用「转义失效」模式；`magic_quotes` 时代同样存在。
- 防御：先按长度截断再转义、或全程使用参数化查询；对长度做业务校验但不要改变转义结果；避免手写字符串拼接 SQL。

## 检测与防御

- 检测：登录参数长度恰好等于限制、以反斜杠/引号结尾；SQL 日志出现未闭合字符串。
- 防御：预处理语句/参数绑定；`substr` 放在转义前；使用 `mb_substr` 并保持类型约束。
