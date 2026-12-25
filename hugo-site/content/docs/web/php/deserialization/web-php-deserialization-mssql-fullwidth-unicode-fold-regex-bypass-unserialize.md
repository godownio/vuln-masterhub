---
id: web-php-deserialization-mssql-fullwidth-unicode-fold-regex-bypass-unserialize
title: MSSQL 全角兼容字符归一化绕过入库正则：$s℮rializedobject$ 入库变 $serializedobject$，读出命中 unserialize 前缀
type: scenario
domain: web
path: web/php/deserialization
technique: mssql-fullwidth-unicode-fold-regex-bypass-unserialize
tags:
- php
- deserialization
- mssql
- unicode
- normalization
- filter-bypass
- regex
- stored-input
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1376
  verified_at: '2026-12-18T19:30:18+08:00'
  notes: '已对照原文与图03/04核对：读侧 retrieve_values 为 preg_match(''/^\$serializedobject\$/i'', $x) ? unserialize(substr($x, 18)) : $x，入库 insert 同正则拦截；原文引 MSSQL 全角字符转 ASCII 特性，用 ℮(U+212E, UTF-8 E2 84 AE) 构造 $s℮rializedobject$ 绕过入库并落库后归一化为 $serializedobject$；18 字节前缀与 substr 起点一致；无比赛名/题目名，domain与path一致，原文无组件版本声明。'
url: /docs/web/php/deserialization/web-php-deserialization-mssql-fullwidth-unicode-fold-regex-bypass-unserialize/
draft: false
kb_aliases:
- MSSQL 全角字符绕过正则
- 入库黑名单 读库反序列化 不一致
- ℮ U+212E 绕过正则
- unicode 归一化 反序列化 触发
---

## 一句话结论

应用对写入值用 ASCII 正则（`/^\$serializedobject\$/i`）拦截、却在读库时用同一正则判断是否 `unserialize(substr($x, 18))` 时，可利用 MSSQL 把全角/兼容 Unicode 字符归一化成 ASCII 的存储行为：写入 `$s℮rializedobject$`（℮ = U+212E，UTF-8 E2 84 AE）不命中入库正则而成功落库，MSSQL 存库时把 ℮ 折成 `e`，读出时成为 `$serializedobject$` 并命中正则触发反序列化——绕过"入库校验"拿到受控对象的 unserialize。

## 原理

- 源码里入库与读出用同一个模式：
  - 写入（insert）：`if (preg_match('/^\$serializedobject\$/i', $x)) { 视为无效数据，不插入 }`；
  - 读出（DB::query → retrieve_values）：`preg_match('/^\$serializedobject\$/i', $x) ? unserialize(substr($x, 18)) : $x`。
- 直接写 `$serializedobject$...` 会在入库时被拦；利用 MSSQL 的字符折叠：原文引文档「MSSQL converts full-width unicode characters to their ASCII representation. For example, if a string contains 0xEF 0xBC 0x84, it will be stored as $.」——把 `serializedobject` 里的 `e` 换成视觉相同、但非 ASCII 的 `℮`（U+212E ESTIMATED SYMBOL，UTF-8 为 E2 84 AE），`$s℮rializedobject$` 不匹配入库正则（℮ ≠ 0x65 的 e），可以插入。
- 字符串存进 MSSQL 后，℮ 被归一化成 ASCII `e`，读出时字段变成 `$serializedobject$` + 序列化串，读侧正则命中 → `unserialize(substr($x, 18))`。相差 18 字节的 `$serializedobject$` 正是前缀长度（1+16+1）。
- 这样攻击者只需往普通表单字段（content）提交一个字符串，就能在随后任何读取该记录的页面（列表/详情）触发 PHP 反序列化，接上 SoapClient 等 POP gadget 继续利用。
- 本质是"入库检查时与读出时的字符串不是同一个"：任何数据库侧的归一化（全角→半角/ASCII、大小写不敏感、尾部空格截断等）都能制造这种不一致。

## 触发条件

- 应用用 ASCII 字符集的正则对写入内容做黑名单/判定，而读库后按同一模式判断是否反序列化（两端判定被数据库归一化拆开）。
- 后端为 MSSQL（由原文行为所述；需验证目标库/排序规则确有该折叠）。
- 用户可控制该字段经数据库落盘并被再次读回。
- 存在可用 POP gadget（如 SoapClient）把反序列化转成 SSRF/RCE。

## 利用步骤

1. 审计源码，找出写入侧与读出侧的正则（本例 `^\$serializedobject\$` 且读侧 `unserialize(substr($x, 18))`）。
2. 构造 content：前缀写成 `$s℮rializedobject$`，再接 `serialize(new Attachment(new SoapClient(...)))` 之类的受控对象串。
3. POST 表单创建记录：入库正则不匹配，成功写入；MSSQL 存库时把 ℮ 归一化成 e。
4. 访问页面触发读取：DB::query 拿到 `$serializedobject$...` → preg_match 命中 → unserialize → 触发 POP 链（如 SoapClient `__call` SSRF）。
5. 注意 substr 起点：`$serializedobject$` 为 18 字节，unserialize 从第 19 字节开始。

## PoC

```php
// 前缀正确写法：$s℮rializedobject$（℮ = U+212E，UTF-8: E2 84 AE）
$s = '$s' . "\xe2\x84\xae" . 'rializedobject$';
// 等价 hex: 24 73 E2 84 AE 72 69 61 6C 69 7A 65 64 6F 62 6A 65 63 74 24
$content = $s . serialize($object);
// POST title=foo&content=$content → 入库正则失败(写入成功) → 读出后命中 → unserialize(substr($x,18))
```

## 变体与关联

- 同篇链路的后续：反序列化出的 `Attachment::__toString` 调用 `$za->open()` → SoapClient `__call` SSRF，以及 `_user_agent` CRLF 请求分裂。
- 同类思路：数据库大小写不敏感比较、尾部空格截断等造成的"写侧检查/读侧取值不一致"，都可把黑名单绕过变成二阶触发。

## 检测与防御

- 不要用"字符串前缀"作为是否反序列化的信任判据；不要把用户可控数据做 `unserialize`（用 JSON、或 `allowed_classes` 白名单）。
- 黑名单校验前先对输入做同等的 Unicode 归一化（或使用 Unicode-aware 规则/白名单），并以数据库实际存储后的值复验。
- 在目标数据库的排序规则/字符集下验证折叠行为（不同 collation 表现可能不同）。
- 审计：搜索 `unserialize(` 与数据库读取结果的组合。
