---
id: web-generic-sqli-applecms-wd-double-encode-chksql-bypass
title: 苹果CMS 8.0 搜索 wd 字符型注入：addslashes 在前、chkSql 循环 urldecode 在后，%25%35%63 在转义之后还原反斜杠并配合未过滤的 ||/if/regexp/sleep 时间盲注
type: scenario
domain: web
path: web/generic/sqli
technique: applecms-wd-addslashes-then-urldecode-double-encoding-backslash-bypass
tags:
- php
- macccms
- cms
- sqli
- waf-bypass
- double-encoding
- time-based
- addslashes
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
affected_versions: 苹果CMS视频分享程序 8.0
verification:
  verified_by: V1185
  verified_at: '2026-12-13T19:55:23+08:00'
  notes: 已对照原文与图片核对苹果CMS 8.0 过滤链顺序与双重编码 payload；盲注未实测
url: /docs/web/generic/sqli/web-generic-sqli-applecms-wd-double-encode-chksql-bypass/
draft: false
kb_aliases:
- 苹果CMS wd 注入
- chkSql 绕过
- 360_safe3 过滤绕过
- 双重 URL 编码绕过
- addslashes 后解码还原反斜杠
- htmlEncode 不过滤反斜杠
---

## 一句话结论

苹果CMS 8.0 搜索参数 `wd` 的过滤链顺序是：`be()` 先做 `addslashes`，随后 `chkSql()` 在循环里反复 `urldecode`，再走 `StopAttack` 正则黑名单，最后 `htmlEncode`（只实体化 `& < > ' "` 等、不处理反斜杠）；`template.php` 里 `$lp['wd']` 直接拼进 `instr(d_name,'…')`。提交双重编码 `%25%35%63`（解码后为 `\`），反斜杠在 addslashes 之后才出现、htmlEncode 又不处理它；黑名单未覆盖 `||`、`if`、`regexp`、`sleep`、反引号，可用 `||if(...regexp(0x…),sleep(3),0)#` 完成时间盲注。

## 原理

- **过滤顺序缺陷**：`be()` 中的 `addslashes` 先执行，只对当时存在的 `'`、`"`、`\` 加反斜杠；`chkSql()` 的 `while(urldecode)` 这时才把 `%25%35%63` 逐层解成 `%5c`、再解成 `\`——这是一个「在转义之后新生成」的反斜杠，addslashes 已无法处理。
- **htmlEncode 不覆盖反斜杠**：它把 `&`、`>`、`<`、`'`、空格、`"`、Tab、CR/LF 替换成实体，反斜杠原样保留，因此新生成的反斜杠可以进入 SQL。
- **黑名单缺口**：`StopAttack` 的正则过滤了 union/select/insert/update、`load_file`、`sleep(` 等部分关键字，但没有过滤 `||`（逻辑或）、`if`、`regexp`、反引号与 `sleep` 的可拼接写法；`getfilter` 未命中即放行。
- **拼接点**：`inc/common/template.php` 用 `instr(d_name,'".$lp['wd']."')>0` 拼接 `$lp['wd']` 到查询，`$lp['wd']` 来自 `vod.php` 中 `chkSql(be('all','wd'))` 的返回值。
- payload 用 `))` 闭合函数/条件、`||` 接 `if(条件, sleep(3), 0)` 触发时间盲注、`#` 注释尾部，末尾的 `%5c` 用于处理模板拼接残留的引号。

## 触发条件

- 苹果CMS 8.0（原文版本），搜索功能可用。
- 过滤顺序为 addslashes 先、urldecode 后（chkSql 循环解码），htmlEncode 不过滤反斜杠。
- StopAttack 黑名单存在 `||`/if/regexp/sleep 缺口。

## 利用步骤

1. 在搜索框提交关键词，抓包确认 `wd` 参数经 `be()`/`chkSql()`。
2. 构造双重编码 payload，使关键反斜杠在解码后出现（`%25%35%63` → `%5c` → `\`），其余部分按黑名单缺口组装。
3. 观察响应时间差异（`sleep(3)`），逐字节判断；也可换报错函数外带。
4. 调试时可把 `sleep` 替换为 `if(...,1,0)` 做布尔判断。

## PoC

```http
GET /index.php?m=vod-search&wd=))%7C%7Cif((select%0b(select(m_name)``from(mac_manager))regexp(0x5e61)),(`sleep`(3)),0)%23%25%35%63 HTTP/1.1
Host: target
```

说明：`%25%35%63` 在 chkSql 解码后变成 `\`，用于闭合模板追加的引号；`||if(...regexp(0x..),sleep(3),0)` 是时间盲注主体，`#` 注释后续 SQL。

## 变体与关联

- 变体：`regexp` 可换 `like`/`instr`；`sleep` 可换 `benchmark`（若未过滤）；报错可用 `updatexml/extractvalue`（需确认黑名单）。
- 关联：360_safe3/360webscan 过滤链绕过、addslashes 后截断/二次解码引入反斜杠的同类卡；根因都是「编码层与转义层次序颠倒」。
- 边界：过滤改为先解码再 addslashes、或 htmlEncode 同时处理反斜杠、黑名单补全时失效。

## 检测与防御

- 检测：`wd` 参数含多重 `%25` 编码、`||`、`if(`、`regexp`、`sleep`、反引号；数据库慢查询/`SLEEP` 日志。
- 防御：统一在解码完成后做参数化查询；禁止字符串拼接 SQL；过滤链改为「先规范化/解码 → 白名单/参数绑定」，不要依赖 addslashes 与黑名单。
