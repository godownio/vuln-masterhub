---
id: web-generic-sqli-json-decode-escape-mysql-separator-waf-bypass
title: JSON 参数 SQL 注入绕 WAF：json_decode 把 \f \n \r \t、\u0009-\u000D、\u0020、\u002B 解码成 MySQL 分隔符，\/ 解码成 / 使 \/**\/ 还原 /**/，绕过只拦明文空格与 /**/ 的 WAF
type: scenario
domain: web
path: web/generic/sqli
technique: json-decode-escape-chars-mysql-separator-waf-bypass
tags:
- web
- sqli
- mysql
- php
- json
- json-decode
- waf-bypass
- parser-differential
- encoding
- burp-intruder
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1533
  verified_at: '2026-12-22T14:10:10+08:00'
  notes: 已对照原文与本地图片（图02 hex 输出、05-07 fuzz 结果、13-17 WAF 实测）核对：%20/%2B、\f\n\r\t、\u0009-\u000D/\u0020/\u002B 经 json_decode 成 MySQL 分隔符，\/**\/ 还原 /**/ 绕过拦截，均与原文一致；已修正步骤1中原文没有的 1=2 示例为「可对照布尔假条件确认」；测试域名/开源系统名/WAF 产品名未入卡；dedup 与既有 JSON/WAF 绕过卡均非同链；原文无版本表述，affected_versions 保持 null
url: /docs/web/generic/sqli/web-generic-sqli-json-decode-escape-mysql-separator-waf-bypass/
draft: false
kb_aliases:
- json 参数 WAF 绕过
- json_decode 转义绕过 WAF
- json 格式 SQL 注入
- json 转义作为 mysql 分隔符
- \n \t 换行制表符绕过 WAF
- \u0009 \u0020 \u002B 分隔符
- \/**\/ 绕过 /**/ 拦截
- json 解析差异 WAF
- Burp Intruder fuzz json 转义
---

## 一句话结论

当 SQL 注入参数以 JSON 形式提交、后端用 PHP `json_decode` 解析后把值拼进 MySQL 时，可利用 JSON 转义与 WAF 的解析差异：`\f`、`\n`、`\r`、`\t` 以及 `\u0009`–`\u000D`、`\u0020`、`\u002B` 经 json_decode 后变成 MySQL 可接受的分隔符（换行、制表、空格、`+`），`\/` 解码为 `/` 使 `\/**\/` 还原成注释 `/**/`；WAF 只按原始文本匹配，看不到这些转义背后的空格与注释，从而绕过只拦明文空格和 `/**/` 的 WAF。

## 原理

- **JSON 字符串转义**：JSON 字符串里 `\"`、`\\`、`\/`、`\b`、`\f`、`\n`、`\r`、`\t`、`\uXXXX` 会被 JSON 解析器解码成对应字符（原文图 1 引用 JSON 语法图：`\/`→solidus、`\f`→formfeed、`\n`→newline、`\r`→carriage return、`\t`→horizontal tab、`\u`+4 位十六进制→Unicode 字符）。
- **解析层差**：WAF 在 JSON 解码前对原始请求文本做规则匹配，看到的是 `\n`、`\t`、` `、`\/**\/` 这些文本；后端 `json_decode` 之后，MySQL 收到的是真正的换行 0x0a、制表 0x09、空格 0x20、注释 `/**/`，SQL 语义完整。
- **原文跟踪**：PHP 测试代码打印 json_decode 后每个字节的 hex，`{"id":"31 and\n1=1"}` 得到 `33,31,20,61,6e,64,0a,31,3d,31`（`and` 与 `1=1` 之间是 0x0a），mysql.log 里也确实带换行，MySQL 中 `where id=31 and` 换行 `1=1` 正常执行。
- **Fuzz 结论**（php5.4.39 + MySQL 5.1.73，json_decode 后直接拼进 SQL）：
  - URL 编码 `%00`–`%FF`：只有 `%20`（空格）与 `%2B`（`+`）能通过 json_decode 存活；`%0A %0B %0C %0D` 等原始控制字符不是合法 JSON 字符串，json_decode 失败。
  - `\`+`%XX` 转义：只有 `%66(f)`、`%6E(n)`、`%72(r)`、`%74(t)` 即 `\f \n \r \t` 被 json_decode 接受，并可作为 MySQL 分隔符。
  - `\u00XX`：`\u0009`、`\u000A`、`\u000B`、`\u000C`、`\u000D`、`\u0020`、`\u002B` 均可被 json_decode 并作为 MySQL 分隔符。
  - 单词中插 `an\%XXd`：全部失败（json_decode 不会丢弃多余转义字符，破坏 MySQL 语法）；`\00`–`\FF` 与 `\x00`–`\xFF` 也不被 json_decode 解析。
- **实战（某云 WAF 产品）**：明文 `?id=1%20and%201=1` 与 JSON 内明文 `{"id":"1%20and%201=1"}` 均被阻断；`{"id":"1%20and%2b1=1"}`、`\f \n \r \t` 的 JSON 转义均不拦；`/**/` 被拦但 `\/**\/` 不拦。

## 触发条件

- 注入参数经 JSON 传递（GET 的 `id={"id":"..."}` 或 JSON body 字段），后端 json_decode 后把值拼进 MySQL 语句（或其他以空白分隔 token 的 SQL 方言）。
- WAF 在 JSON 解码前按原始文本匹配空格、`/**/` 等，未对 JSON 转义递归解码。
- 后端为 PHP `json_decode` 等标准 JSON 解析器；数据库为 MySQL（原文环境 php5.4.39 + MySQL 5.1.73）。
- 能通过响应长度等差异判断 payload 是否执行成功。

## 利用步骤

1. 确认注入点：`?id={"id":"31 and 1=1"}` 正常执行（原文示例；可对照布尔假条件确认）。
2. 确认 WAF 规则：分别发 `?id=1%20and%201=1`（明文）、`?id={"id":"1%20and%201=1"}`（JSON 内明文），观察是否被阻断。
3. 用 Burp Intruder 对 `{"id":"31 and%(00-FF)1=1"}`（URL 编码）、`{"id":"31 and\%(00-FF)1=1"}`（反斜杠转义）、`{"id":"31 and\u00(00-FF)1=1"}`（Unicode 转义）fuzz，按响应长度筛出可用分隔符：`%20 %2B \f \n \r \t \u0009 \u000A \u000B \u000C \u000D \u0020 \u002B`。
4. 绕过 `/**/` 拦截：把 `/**/` 写成 `\/**\/`（JSON 中 `\/` 解码为 `/`），即 `{"id":"1%20and\/**\/1=1"}`。
5. 用可用分隔符/注释构造完整注入 payload（联合查询、盲注等）。

## PoC

测试 harness（打印 json_decode 后每个字节的 hex，验证转义落地）：

```php
include_once 'global.php';
$id = json_decode($_GET['id'])->id;
for($i = 0; $i < strlen($id); $i ++)
{
printf("%x",ord($id[$i]));
echo ",";
}
$arc = getArticleInfo($id);
```

```text
http://127.0.0.1/show.php?id={"id":"31 and\n1=1"}
输出：33,31,20,61,6e,64,0a,31,3d,31   （\n → 0x0a）
```

Burp Intruder 用例（Payload 位替换为 00–FF）：

```text
id={"id":"31 and%(00-FF)1=1"}
id={"id":"31 and\%(00-FF)1=1"}
id={"id":"31 and\u00(00-FF)1=1"}
id={"id":"31 an\%(00-FF)d 1=1"}
id={"id":"31 and\x(00-FF)1=1"}
```

实战绕过 payload（某云 WAF 下均未被拦）：

```text
?id={"id":"1%20and%2b1=1"}
?id={"id":"1%20and\f1=1"}
?id={"id":"1%20and\/**\/1=1"}
```

## 变体与关联

- 关联：[[web-generic-sqli-json-unicode-escape-charunicodeescape-mssql]]（JSON `\u27` 让单引号到达 MSSQL，sqlmap charunicodeescape）、[[web-generic-sqli-postgres-waf-comment-quote-bypass]]（PostgreSQL `/*"*/` 注释 + JSON Unicode 转义）、[[web-generic-sqli-json-content-type-downgrade-waf-bypass]]（Content-Type 降级让 WAF 不解析 JSON 体）、[[web-generic-sqli-json-decode-stripslash-vcode-bypass-updatexml]]（json_decode 去反斜杠还原单引号）。
- 变体：`%2B`/`+` 的 `+`（MySQL 里 `and+1=1` 同样可解析）；` ` 替代空格；`\/**\/` 替代 `/**/`；`\n`/`\r`/`\t`/`\f`/`\u000B`/`\u000C` 作为分隔符。原始 `%0A` 等控制字符不能直接放进 JSON 字符串（非法 JSON），必须走 JSON 转义。
- 局限：仅当后端确实对参数做 json_decode 且 WAF 不解码 JSON 转义时成立；WAF 若对 JSON 递归解码后再匹配则失效。

## 检测与防御

- WAF/网关：对 JSON 正文先递归解析并解码（`\uXXXX`、`\n`、`\t`、`\/` 等）再做规则匹配，不要只匹配原始字节；注意 `\/`→`/` 的还原。
- 根治：SQL 参数化查询，JSON 字段只作参数值不参与拼接。
- 检测信号：JSON 参数中出现 `\u0009`/`\u000A`/`\u0020`/`\u002B`/`\/` 等转义与 SQL 关键字组合；同一接口大量 00–FF 单字符 payload 的 fuzz 流量（响应长度异常变化）；Burp Intruder 特征。
- 原文建议：WAF 产品设计需充分考虑业务系统的数据交互流程，对 json/base64 等编码中的特殊字符处理是薄弱环节。
