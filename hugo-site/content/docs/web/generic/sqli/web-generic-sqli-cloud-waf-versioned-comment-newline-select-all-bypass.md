---
id: web-generic-sqli-cloud-waf-versioned-comment-newline-select-all-bypass
title: 云 WAF 推理式绕过：版本注释内嵌 %0a 配合 select all/distinct 变体，union/*!50000select%0aall*/ 绕过 union select 拦截
type: scenario
domain: web
path: web/generic/sqli
technique: cloud-waf-versioned-comment-newline-select-all-bypass
tags:
- web
- sqli
- mysql
- waf-bypass
- versioned-comment
- inline-comment
- newline
- fuzz
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1540
  verified_at: '2026-12-22T16:41:07+08:00'
  notes: 已对照原文核对：4 组对照实验（/*!12345%0aselect%20all*/ 被拦、/*!12345select%0aall*/ 放行、/*!12345%0aselect%0aall*/ 被拦、/*!select%0aall*/ 被拦）、三条 Bypass Payload 与推理结论均与原文一致；与主机防护版本注释数字规则卡为同篇不同 WAF 案例的独立手法，append_scenario 边界成立。原文截图未下载，未实测复现。
url: /docs/web/generic/sqli/web-generic-sqli-cloud-waf-versioned-comment-newline-select-all-bypass/
draft: false
kb_aliases:
- /*!50000select%0aall*/
- select%0aall 绕过
- 云 WAF 推理 fuzz 绕过
- 版本注释内嵌换行
- union/*!50000select%0aall*/
- select distinct 变体绕过
- 推理式 WAF 绕过
---

## 一句话结论

当某云 WAF 拦截 `union select`、`select from` 的相邻组合而不拦 `union from` 时，可把 select 藏进版本注释并让数字紧贴 select、在 select 与 all/distinct 之间嵌入 `%0a`：`1' union/*!50000select%0aall*/username from users%23`（或 `%0adistinct`、`%0adistinctrow`）；WAF 归一化时忽略 %0a，把 `50000selectall` 当成一个非关键字 token 而不命中 `union select`，MySQL 则执行 `select all … from` 完成注入。

## 原理

- **先推理 WAF 规则**：原文先测出该云 WAF 的行为——`union+select` 拦截、`select+from` 拦截、`union+from` 不拦截，于是判断关键点是绕过 `select` 关键字；`select all`、`select distinct`、`select distinctrow` 是可用的替代形态（`select` 与 `from` 不再相邻）。
- **版本注释 + 换行**：直接用 `/*!12345select all*/` 这类版本注释写法会被识破拦截；作者改为在版本注释里使用 `%0a` 换行，并通过一组对照实验推断 WAF 的归一化行为：
  - `/*!12345%0aselect%20all*/` 被拦截；
  - `/*!12345select%0aall*/` 放行；
  - `/*!12345%0aselect%0aall*/` 被拦截（说明 WAF 能识别「数字 + 换行 + select」的形式，检测到 `12345select` 就拦截）；
  - `/*!select%0aall*/` 被拦截（无版本号时归一化后就是 `union select`）。
- **为什么成立**：WAF 在语法检测时会忽略/归一化 `%0a` 换行（作者据此推断其规则对 `%0a` 做剥离后再匹配）：`/*!12345select%0aall*/` 归一化后为 `12345selectall`，数字紧贴 select，不构成 `union select` 关键字相邻；而 MySQL 侧版本号 12345（1.23.45，低于 5.x）使版本注释内容 `select%0aall` 被当作 `select all` 执行。`%0a` 放在 select 与 all 之间，使 SQL 的 `select all` 成立，同时让 WAF 的 `select+from` 相邻规则落空。
- **原文结论**：WAF「忽略 %0a 换行」本是为过滤服务，反而可被利用来做 Bypass；推理要配合对照实验验证。
- 原文未标注 WAF 与 MySQL 具体版本。

## 触发条件

- 目标为 MySQL（版本注释 + `%0a` 换行语义成立），存在可回显或可观察的 SQL 注入点。
- WAF 对 `union select`、`select from` 做相邻关键字组合拦截，而 `union from` 不拦截（原文某云 WAF 行为）。
- 版本注释号需低于目标 MySQL 版本（50000 = 5.00.00、12345 = 1.23.45 均可在 5.x 执行）。
- 需要能对 WAF 做逐条对照探测（拦截页/放行可区分）。

## 利用步骤

1. 测 WAF 规则：确认 `union+select` 拦、`select+from` 拦、`union+from` 不拦。
2. 用版本注释 + `%0a` 构造：`union/*!50000select%0aall*/`，后面直接接列名与 `from` 表名。
3. 需要时把 `all` 换成 `distinct` / `distinctrow`。
4. 若被拦，按对照实验排查：`%0a` 不能放在数字与 select 之间（`/*!12345%0aselect…*/` 会被拦）、不能去掉版本号（`/*!select…*/` 会被拦）。

## PoC

```text
1' union/*!50000select%0aall*/username from users%23
1' union/*!50000select%0adistinct*/username from users%23
1' union/*!50000select%0adistinctrow*/username from users%23
```

（原文 Bypass Payload；原文以截图展示回显，截图未随文下载。）

## 变体与关联

- 变体：`%0aall` 换成 `%0adistinct`、`%0adistinctrow`；版本号可用其他低于目标 MySQL 的 5 位数（原文验证过 12345 与 50000）。
- 关联：[[web-generic-sqli-versioned-comment-newline-tamper-waf-bypass]]（sqlmap 自定义 tamper 用 `union%0a/*!12345select*/`、`%0a/*!12345from*/` 拆关键字，换行在注释外）、[[web-generic-sqli-host-waf-versioned-comment-digit-rule-bypass]]（版本注释数字区间规则）、[[web-generic-sqli-yunsuo-versioned-comment-nested-keyword-split-bypass]]（嵌套版本注释拆分关键字）、[[web-generic-sqli-mysql-union-syntax-mutation-bypass]]（union all/distinct 等变形）。
- 边界：依赖该云 WAF 对 `%0a` 的归一化与关键字匹配实现；WAF 若把版本注释内容按词法解析后检测则失效；原文未给出 WAF 版本。

## 检测与防御

- WAF/网关：对 `/*!` 版本注释先解析/还原其内容再做关键字与组合检测；不要把 %0a 简单剥离后再按整串匹配（数字紧贴关键字会绕过）。
- 服务端：参数化查询，避免拼接。
- 检测特征：参数中出现 `/*!` 版本注释内含 `%0a`/换行与 `select all`/`distinct` 组合；`union/*!` 结构。
