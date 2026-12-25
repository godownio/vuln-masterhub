---
id: web-generic-sqli-discuz-plugin-db-format-percent-i-order-by-injection
title: Discuz 插件把用户输入当 DB::format 的 %i 占位符：ORDER BY 原样拼接致 SQL 注入，extractvalue 报错注入回显
type: scenario
domain: web
path: web/generic/sqli
technique: discuz-plugin-db-format-percent-i-order-by-sqli
tags:
- php
- discuz
- plugin
- sqli
- order-by
- error-based
- placeholder
- web
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1527
  verified_at: '2026-12-22T11:54:52+08:00'
  notes: 已对照原文核对：Discuz 插件把 GET orderfield（仅 trim）作为 DB::fetch_all 的 %i 参数，SQL 为 ORDER BY %i DESC；DB::format 的 %i 分支 $ret .= $arg[$find] 原样拼接（%d 用 dintval、%s 用 quote），orderfield=111select 报错确认、extractvalue(1, concat(0x3a, version())) 报错回显，与原文代码和 payload 一致；原文提及 Discuz 全局 WAF 未展开，卡片已注明。插件名/插件目录与致谢个人 ID 已匿名化为占位符，Discuz 开源名保留；affected_versions 未设（原文未给受影响版本，仅提 X3.2 为当时最新版）；8 张外链截图未下载，卡片未依赖图内独有细节。dedup 仅自身命中，候选为其他框架/产品 ORDER BY 注入，非同链；库内无其他 DB::format %i 卡。
url: /docs/web/generic/sqli/web-generic-sqli-discuz-plugin-db-format-percent-i-order-by-injection/
draft: false
kb_aliases:
- Discuz 插件 SQL 注入
- DB::format %i 注入
- '%i 占位符 原样拼接'
- orderfield ORDER BY 注入
- Discuz 插件 0day
- extractvalue ORDER BY 报错注入
- plugin.php 插件参数注入
---

## 一句话结论

Discuz 的 `DB::format()` 格式化 `%i` 占位符时把参数**原样**拼进 SQL（`$ret .= $arg[$find];`，不 quote 不转数值）；当插件把用户可控参数（原文示例为 GET 的 `orderfield`，只做 `trim()`）作为 `%i` 参数传入 `DB::fetch_all()`/`DB::query()` 时，注入点落在 `ORDER BY` 位置，可用 `extractvalue()` 报错注入读出数据库信息。

## 原理

- **插件入口**：Discuz 插件通过 `plugin.php?id=<插件目录>:<模块名>` 访问，最终执行 `source/plugin/<插件目录>/<模块名>.inc.php`。原文示例插件的小说主页对应 `readmain.inc.php`。
- **可控参数**：插件第 7 行 `$orderfield = isset($_GET['orderfield']) && trim($_GET['orderfield']) ? trim($_GET['orderfield']) : 'views';` 只对 `orderfield` 做了 `trim()`。
- **进入 %i**：该值作为第 3 个参数传入表类的 `fetch_by_get($cate, $num, $orderfield)`，其 SQL 为 `SELECT * FROM %t WHERE category_id=%d AND is_top=1 ORDER BY %i DESC,ordernum DESC LIMIT %d`。
- **DB::format 的 %i 分支**：`DB::fetch_all` → `DB::query` → `DB::format` 按 `%t/%s/%f/%d/%i/%n` 依次替换。`%d` 用 `dintval()` 转整数、`%s` 用 `quote()` 加引号转义，而 `%i` 分支是 `$ret .= $arg[$find];`——**完全原样拼接**，设计上用于 ORDER BY 字段名/表达式这类标识符。
- **为什么成立**：`%i` 的前提是调用方传入可信的字段名；插件把用户输入直接当 `%i` 参数，就破坏了该前提，用户输入原样落在 `ORDER BY` 之后，成为可注入的 SQL 表达式。Discuz 自带全局 WAF 过滤了部分字符，最终用 `extractvalue()` 报错注入完成利用。
- **验证**：提交 `orderfield=111select` 时 SQL 报错，说明输入已带入 SQL；换用 extractvalue payload 成功回显 `version()`。

## 触发条件

- Discuz 站点安装了把用户输入直接作为 `%i` 参数传入 `DB::fetch_all`/`DB::query` 的插件（原文示例为某第三方小说阅读插件）。
- 参数用户可控（GET/POST），且仅做 `trim()` 等弱处理。
- 注入点在 `ORDER BY` 位置，可用报错注入（或盲注）承载；需绕过 Discuz 全局 WAF 的字符过滤（原文未展开 WAF 细节）。

## 利用步骤

1. 由 `plugin.php?id=<插件目录>:<模块名>` 定位 `source/plugin/<插件目录>/<模块名>.inc.php`。
2. 审计插件代码：搜索 `DB::fetch_all`/`DB::query` 调用，看 `%i` 占位符对应的参数是否来自 `$_GET/$_POST`（原文定位到 `orderfield` → `ORDER BY %i`）。
3. 提交 `orderfield=111select` 之类值，观察 SQL 报错确认注入。
4. 用 `extractvalue(1, concat(0x3a, version()))` 在 ORDER BY 位置做报错注入回显数据。
5. 按 WAF 过滤情况微调 payload（原文未给出 WAF 细节）。

## PoC

```http
GET /plugin.php?id=<插件目录>:readmain&orderfield=111select HTTP/1.1
Host: discuz3.localhost
# SQL 报错 → 确认 orderfield 被原样带入 ORDER BY

GET /plugin.php?id=<插件目录>:readmain&orderfield=extractvalue(1, concat(0x3a, version()))%20 HTTP/1.1
Host: discuz3.localhost
# 报错回显数据库版本（XPATH syntax error: ':5.x.xx'）
```

## 变体与关联

- 同类 ORDER BY 位置注入：[[web-generic-sqli-thinkphp5-order-array-key-field-injection]]（ThinkPHP order 数组 key）、[[web-generic-sqli-jfinalcms-baseform-orderby-extractvalue]]（form.orderColumn）、[[web-generic-sqli-filepress-order-orderby-time-blind]]（order 参数）。
- 其他 Discuz 漏洞卡（同产品不同点）：[[web-php-rce-discuz-install-lock-reinstall-tablepre-config-injection]]、[[web-generic-sqli-discuz-uc-appid-second-order-config-addslashes]]。
- 变体：报错函数被拦时可改布尔/时间盲注；`%i` 若被用于其他标识符位置同理可注入；Discuz 全局 WAF 的绕过原文提及但未展开。

## 检测与防御

- 插件中 `%i` 参数不得来自用户输入；ORDER BY 字段用白名单映射（如 `views/downloads/...` → 固定字段名）。
- Discuz 全局 WAF 只是缓解，不能替代参数化/白名单。
- 审计时重点 grep `DB::fetch_all`/`DB::query` 里的 `%i` 与用户输入；只安装经审核的插件并定期 review。
- 检测：`orderfield`/`order`/`sort` 等参数出现 `extractvalue`/`updatexml`/`concat`/`version()` 等报错注入特征。
