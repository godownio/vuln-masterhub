---
id: web-generic-sqli-mysql-load-file-no-select-if-blind
title: select 被过滤时的文件读取盲注：不写 select，直接用 load_file() 进 if()/hex()/like 条件表达式做布尔判断
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-load-file-without-select-expression-blind
tags:
- mysql
- sqli
- load-file
- waf-bypass
- blind
- keyword-bypass
- file-read
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1366
  verified_at: '2026-12-18T15:53:05+08:00'
  notes: 已对照原文全文核对（本篇 10 张图片为外链，下载失败，0 本地图，按正文核对）：原文 0x8.3 中 select 被过滤时用 if((hex(load_file(0x2f6574632f706173737764))like(0x25)),1,2) 读文件并做布尔判断，无 select 直接让 load_file 参与表达式运算，与卡片一致；FILE 权限/secure_file_priv（NULL 禁读、指定目录限目录、空不限制）前提与原文 0x5 一致；card 中逐位盲注与 sleep 时间盲注为合理延伸并已标示意。dedup 复核：与 like-filtered、insert-function、union-load-file-read、handler 等仅 related，非同链；与 ctf-misc 无关。无来源 URL/作者/CTF 名，domain=web 与 path 首段一致，无 affected_versions 声明。
url: /docs/web/generic/sqli/web-generic-sqli-mysql-load-file-no-select-if-blind/
draft: false
kb_aliases:
- load_file 无 select
- select 过滤 load_file 盲注
- 无 select 读文件
- hex(load_file) like 盲注
- FILE 权限 无 select 文件读取
---

## 一句话结论

当 WAF/黑名单把 `select` 关键字过滤掉、但数据库账号有 FILE 权限且 secure_file_priv 允许时，可以不写 select，直接在条件表达式里用 `load_file(0x<路径hex>)` 读文件，再用 `if(hex(load_file(...))like(0x...),1,2)` 之类的比较做盲注——`load_file` 是函数而非语句，能独立出现在 `and`/`if` 表达式中。

## 原理

- `load_file()` 是函数调用，不需要出现在 SELECT 语句里；`and if((hex(load_file(0x2f6574632f706173737764))like(0x25)),1,2)` 这类写法在 WHERE 条件中直接可用。
- 过滤 `select` 的黑名单通常只拦 SELECT 语句/子查询写法；`load_file` 不在黑名单时即可绕过。
- 用 `hex()` 把文件内容转成十六进制字符串，避免引号/非 ASCII 字节带来的语法问题，再用 `like`/比较做逐字符判断（hex 字符集 0-9a-f），实现无回显的布尔盲注。
- 前提与普通 load_file 相同：`show variables like '%secure%'` 看 secure_file_priv（NULL 禁读、目录限该目录、空则不限制），账号需 FILE 权限。

## 触发条件

- 存在 SQL 注入点，且 WAF/黑名单过滤 `select`（但未过滤 `load_file`/`if`/`hex`/`like`）；
- 数据库账号具备 FILE 权限，secure_file_priv 允许目标路径；
- 存在可观测的布尔/时间差异（如页面两种响应）。

## 利用步骤

1. 确认 select 被过滤但可注入（用 `if(1=1,...)`、`xor` 等探针看响应差异）。
2. 路径转十六进制：`/etc/passwd` → `0x2f6574632f706173737764`。
3. 先用 `if((hex(load_file(0x...))like(0x25)),1,2)` 判断文件是否读得到（0x25 即 `%`）。
4. 逐位盲注：把 like 的 0x 串换成 hex 前缀 + `%`（如 `0x726f6f74...25`），按响应真假恢复文件内容；无内容回显时也可用 `sleep()` 做时间盲注。

## PoC

```sql
-- 原文示例（select 被过滤时，load_file 直接作为条件表达式参与运算）
if((hex(load_file(0x2f6574632f706173737764))like(0x25)),1,2)
```

```text
# 拼进注入点（示意，时间盲注）
1' and if((hex(load_file(0x2f6574632f706173737764))like(0x25)),sleep(3),0)--+
```

## 变体与关联

- 变体：把 `like` 的比较值换成 hex 前缀 `0x<hex>%` 逐字符盲注；也可将其它函数（`ascii()`/`substr()`）用在 `if()` 条件里做比较。
- 关联：常规 `load_file` 读文件（需要 select/union 回显位）、`select` 被过滤时改用 HANDLER 语句取数据。
- 边界：`secure_file_priv` 为 NULL 或不在允许目录时失败；`load_file` 也被黑名单过滤时失效。

## 检测与防御

- 生产环境关闭详细数据库报错；WAF 黑名单覆盖 `load_file`、`into outfile`、`into dumpfile` 等文件函数，而非只拦 `select`。
- 数据库账号最小权限（不给 FILE），`secure_file_priv` 设为 NULL 或受限目录。
- 检测：请求参数出现 `load_file(`、`hex(load_file`、`0x2f...` 路径 hex 等特征。
