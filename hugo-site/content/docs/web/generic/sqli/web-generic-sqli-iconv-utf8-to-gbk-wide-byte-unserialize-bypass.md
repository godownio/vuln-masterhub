---
id: web-generic-sqli-iconv-utf8-to-gbk-wide-byte-unserialize-bypass
title: PHP 转义后经 iconv('utf-8','gbk') 转换再执行 SQL：GBK 编码尾字节 0x5C 吃掉转义反斜杠造成宽字节注入，base64+unserialize 参数绕过全局过滤
type: scenario
domain: web
path: web/generic/sqli
technique: iconv-utf8-gbk-wide-byte-sqli-unserialize-filter-bypass
tags:
- sqli
- gbk
- wide-byte
- iconv
- utf-8
- php
- unserialize
- base64
- filter-bypass
- mysql
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1302
  verified_at: '2026-12-15T11:35:43+08:00'
  notes: '已对照 content.md 全文核对（本篇图片均为外链未落盘）：原文 ajax.php $file = unserialize(base64_decode($data)) 绕全局过滤、$db->query_unbuffered(is_utf8() ? $sql : iconv(''utf-8'',''gbk'',$sql))、宽字节注入发生在 INSERT 语句有回显、UTF-8 版客户端注入点默认关闭故须 GBK 版、in_share=1/file_description 回显位，均与卡片一致；已用本机 Python 验证 錦 U+9326 的 UTF-8 E9 8C A6 → GBK E5 5C 机制成立（原文未在正文给出具体 payload，仅在截图）。dedup 仅自身 exact 重复，top related 为 gbk-wide-byte-escape-bypass(0.9203)/ctf-ezsql(0.9104)，与 addslashes+%df 经典宽字节及 %bf%27 卡机制不同（本卡是转义后 iconv UTF-8→GBK 的合法汉字尾字节 0x5C + base64/unserialize 绕过滤），dedup_review 成立；无 sources 字段；标题/别名/正文无比赛名；domain=web=path 首段；原文无受影响版本，不设 versions；未验证点：原文截图未落盘、未实际复现目标。'
url: /docs/web/generic/sqli/web-generic-sqli-iconv-utf8-to-gbk-wide-byte-unserialize-bypass/
draft: false
kb_aliases:
- iconv 宽字节驱动注入
- UTF-8 转 GBK 后宽字节注入
- iconv utf-8 gbk wide byte sqli
- GBK 尾字节 0x5C 逃逸
- unserialize base64_decode 绕过全局过滤
- 錦 宽字节
---

## 一句话结论

应用在 UTF-8 输入上完成转义并拼好 `$sql`，但执行前因目标是 GBK 版而调用 `iconv('utf-8','gbk',$sql)`：注入值里若含一个 UTF-8 字符其 GBK 编码尾字节为 `0x5C`（如 `錦` U+9326 → `E5 5C`），转换产生的 `0x5C` 会与紧随的转义反斜杠 `0x5C` 组成“转义后的普通反斜杠”，后面的单引号 `0x27` 失去转义而闭合字符串，形成宽字节 SQL 注入；若参数以 `unserialize(base64_decode($data))` 形式进入，全局过滤只看到 Base64 文本、永远看不到解码后的引号与关键字，进一步绕过过滤。

## 原理

- **转义与编码转换的顺序错位**：全局过滤/转义（如 `addslashes`、`mysql_escape_string` 或自定义 filter）在 UTF-8 字符串上进行，把 `'` 变成 `\'`（字节 `5C 27`），以为安全。
- **iconv 改变了字节边界**：查询前 `iconv('utf-8','gbk',$sql)` 把整条 SQL 由 UTF-8 转成 GBK。某些汉字的 UTF-8 编码转成 GBK 后，两字节编码的末字节恰好是 `0x5C`（反斜杠），例如 `錦`（U+9326，UTF-8 `E9 8C A6`，GBK `E5 5C`）。于是 `錦\'` 经转换变成 `E5 5C 5C 27`：`E5 5C` 是汉字 `錦`，`5C 5C` 被 MySQL 解析为转义后的普通反斜杠，剩下的 `27` 就是未被转义的单引号，SQL 字符串被提前闭合 → 注入。
- **为什么是“宽字节注入”**：根因与 `%df` 宽字节注入同类——转义函数按字节/UTF-8 视角处理，而数据库按 GBK 多字节字符集解析，二者对字节边界理解不一致；区别是本例的引导字节不是攻击者硬塞的 `%df`，而是合法汉字转换后的 GBK 尾字节。
- **绕过全局过滤**：`$file = unserialize(base64_decode($data));` 直接取用户传入的 Base64+序列化数据，过滤函数看到的是 Base64 字符集（没有引号、`select` 等关键字），解码反序列化成数组对象后其值被拼进 SQL，过滤形同虚设。
- **触发时机**：多见于同时维护 UTF-8 与 GBK 两个版本、用 `is_utf8()` 分支在查询前做 `iconv` 的老 PHP 系统（网盘/CMS 等），且转义发生在 `iconv` 之前、拼 SQL 之后；若使用参数化查询或先转码再用字符集感知的函数转义则不成立。
- **利用面**：注入落在 INSERT 语句时可通过回显字段/返回包读取结果，不一定需要盲注；若为盲注则用布尔/时间条件。

## 触发条件

- 目标为 PHP + MySQL/MariaDB，GBK（或 GB18030）字符集路径；代码在 UTF-8 下拼 SQL 并转义后调用 `iconv('utf-8','gbk',$sql)`（或等价 `convert_str`）再执行。
- 攻击者控制的字符串能进入 SQL 且与转义的单引号相邻；可输入一个 GBK 尾字节为 `0x5C` 的字符（如 `錦`、部分日韩汉字）。
- 全局过滤只作用于原始参数；存在 base64/unserialize 或其它中转编码形式的输入（如 `unserialize(base64_decode($data))`）绕过过滤。
- 若是双版本系统，需要命中 GBK 分支（`is_utf8()` 为假 / 响应 charset 为 GBK）。

## 利用步骤

1. 识别编码分支：看响应头 charset、`is_utf8()` 判断、`convert_str`/`iconv` 调用点。
2. 定位可控入参：找 `base64_decode`+`unserialize` 后进入 SQL 的位置，或在普通参数中确认转义后仍会经 iconv 转码。
3. 构造宽字节载荷：在需逃逸的单引号前放 `錦`（或任一 UTF-8→GBK 尾字节 0x5C 的字符），使 `錦\'` → `E5 5C 5C 27`，单引号逃逸；随后闭合/拼接 SQL。
4. 若参数是 base64(serialize(array))，把上述载荷放进数组对应字段再 base64 编码提交。
5. 在 INSERT/UPDATE 等有回显的语句中把 SELECT 表达式放进长文本字段读取结果；否则用布尔/时间盲注。
6. 验证：MySQL 报错或回显出现预期数据；用 `SELECT @@version` 等确认。

## PoC

概念性验证（转义后 iconv 造成的字节合并）：

```php
// 输入包含 錦 与单引号（实际以 base64+serialize 形式提交以绕过全局过滤）
$input = "1錦'";
$escaped = addslashes($input);          // UTF-8: 1 E9 8C A6 5C 27  →  錦\'
$sql = "INSERT ... VALUES ('" . $escaped . "')";
$sql = iconv('utf-8', 'gbk', $sql);     // 錦 → E5 5C，得到 ... E5 5C 5C 27 ...
// MySQL 按 GBK 解析：E5 5C=錦，5C 5C=\，27=' → 单引号逃逸
$db->query_unbuffered($sql);
```

（原文未给出具体 payload 文本，仅在截图中展示；`錦` 的 GBK 尾字节 0x5C 机制与库内通达 OA 卡经本机 iconv 验证一致，此处为原理性示意。）

## 变体与关联

- **同类宽字节**：[[web-generic-sqli-gbk-wide-byte-escape-bypass]]（addslashes 后 `%df` 引导字节的经典宽字节）、[[web-generic-sqli-gbk-wide-byte-ctf-ezsql]]（`%bf%27`）。
- **同一 iconv 机理、不同 sink**：[[web-php-rce-tongda-oa-api-ali-upload-work-php-json-eval-iconv]]（`var_export` + `iconv("UTF-8","GBK")` 后 `eval`，`錦` 尾字节 0x5C 吃反斜杠逃逸单引号）、[[web-php-rce-tongda-oa-appbuilder-getdata-portal-eval]]（反方向 `iconv("GBK","UTF-8")`）。
- **实际案例**：[[web-php-xxxdisk-unauth-upload-ads-iconv-sqli-filename-getshell]]（网盘系统 `ajax.php` 的 `unserialize(base64_decode($data))` + `iconv('utf-8','gbk',$sql)` INSERT 回显注入）。
- **变体**：`convert_str` 封装内 iconv；GB18030 的 4 字节编码也可能产生同类尾字节；并非所有汉字都行，需要挑 GBK 尾字节 0x5C 的字符（可用脚本遍历 UTF-8→GBK 码表筛选）。
- **边界**：参数化查询、`mysqli_real_escape_string` + 正确连接字符集、或在转码之后再做字符集感知转义时不成立；连接字符集为 UTF-8 时 iconv 分支不触发。

## 检测与防御

- **修复**：停止“先 UTF-8 转义再 iconv 转码”的做法；统一连接字符集（`SET NAMES gbk` / `mysqli_set_charset`）并使用 `mysqli_real_escape_string`/prepared statement；若必须转码，先 iconv 到目标编码再做字节安全处理。
- **检测**：代码审计搜 `iconv(`、`convert_str` 与 SQL 拼接同事出现；SQL 日志/报错中出现 GBK 乱码与孤立引号；请求参数为长 Base64 后接 unserialize。
- **观念**：全局过滤不等于 sink 安全，中转编码（base64/unserialize）会让明文过滤失效；转义必须与数据库实际字符集一致。
